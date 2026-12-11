package io.spiffe.provider;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.X509Source;
import org.apache.commons.lang3.StringUtils;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Utility class to create instances of {@link SSLContext} initialized with a {@link SpiffeKeyManager} and
 * a {@link SpiffeTrustManager} that are backed by the Workload API.
 */
public final class SpiffeSslContextFactory {

    private static final String DEFAULT_SSL_PROTOCOL = "TLSv1.2";

    private SpiffeSslContextFactory() {
    }

    /**
     * Creates an {@link SSLContext} initialized with a {@link SpiffeKeyManager} and {@link SpiffeTrustManager}
     * that are backed by the Workload API via an {@link DefaultX509Source}.
     * <p>
     * Unless {@link SslContextOptions.SslContextOptionsBuilder#revalidatePeerOnHandshake(boolean)} is set to false,
     * the peer is checked after the initial handshake of each connection, including a handshake that resumes an
     * earlier session. Session resumption remains enabled. The returned context then wraps the sockets, server
     * sockets and engines of the TLS provider, and it cannot be initialized again.
     *
     * @param options {@link SslContextOptions}. The option {@link DefaultX509Source} must be not null.
     *                The SPIFFE IDs of the peers are verified with the <code>spiffeIdVerifier</code>, checked
     *                against the <code>acceptedSpiffeIdsSupplier</code>, or accepted if <code>acceptAnySpiffeId</code>
     *                is set. One of them must be configured.
     *                If the sslProtocol is not provided, the default TLSv1.2 is used.
     * @return an initialized {@link SSLContext}
     * @throws IllegalArgumentException if the {@link DefaultX509Source} is not provided in the options,
     *                                  if neither a <code>spiffeIdVerifier</code>, an
     *                                  <code>acceptedSpiffeIdsSupplier</code> nor <code>acceptAnySpiffeId</code>
     *                                  is configured, or if a <code>spiffeIdVerifier</code> is configured together
     *                                  with an <code>acceptedSpiffeIdsSupplier</code> or <code>acceptAnySpiffeId</code>
     * @throws NoSuchAlgorithmException if there is a problem creating the SSL context
     * @throws KeyManagementException   if there is a problem initializing the SSL context
     */
    public static SSLContext getSslContext(SslContextOptions options)
            throws NoSuchAlgorithmException, KeyManagementException {
        Objects.requireNonNull(options, "options must not be null");

        if (options.x509Source == null) {
            throw new IllegalArgumentException("x509Source option must not be null, an X.509 Source must be provided");
        }

        if (options.spiffeIdVerifier != null
                && (options.acceptAnySpiffeId || options.acceptedSpiffeIdsSupplier != null)) {
            throw new IllegalArgumentException("SSL context should not be configured with a SPIFFE ID verifier " +
                    "together with a Supplier of accepted SPIFFE IDs or with acceptAnySpiffeId=true");
        }

        if (options.spiffeIdVerifier == null
                && !options.acceptAnySpiffeId && options.acceptedSpiffeIdsSupplier == null) {
            throw new IllegalArgumentException("SSL context should be configured either with a SPIFFE ID verifier, " +
                    "with a Supplier of accepted SPIFFE IDs or with acceptAnySpiffeId=true");
        }

        final SSLContext sslContext = newSslContext(options);
        final SpiffeTrustManager trustManager = newTrustManager(options);
        final KeyManager[] keyManagers = new SpiffeKeyManagerFactory().engineGetKeyManagers(options.x509Source);

        // JSSE and the re-validation after the handshake use this one instance.
        sslContext.init(keyManagers, new TrustManager[]{trustManager}, null);
        if (options.revalidatePeerOnHandshake) {
            // The key managers present this SVID: a client drops resumed sessions that carry an older one.
            final X509Source source = options.x509Source;
            return RevalidatingSslContext.wrap(sslContext, trustManager, () -> {
                final X509Svid svid = source.getX509Svid();
                return svid == null ? null : svid.getLeaf();
            });
        }
        return sslContext;
    }

    private static SpiffeTrustManager newTrustManager(final SslContextOptions options) {
        if (options.spiffeIdVerifier != null) {
            return new SpiffeTrustManager(options.x509Source, options.spiffeIdVerifier);
        }

        final TrustManager[] trustManagers;
        if (options.acceptAnySpiffeId) {
            trustManagers = new SpiffeTrustManagerFactory().engineGetTrustManagersAcceptAnySpiffeId(options.x509Source);
        } else if (options.acceptedSpiffeIdsSupplier != null) {
            trustManagers = new SpiffeTrustManagerFactory()
                    .engineGetTrustManagers(options.x509Source, options.acceptedSpiffeIdsSupplier);
        } else {
            trustManagers = new SpiffeTrustManagerFactory().engineGetTrustManagers(options.x509Source);
        }

        // The factory documents SpiffeTrustManager as the type it returns. Anything else would not be what is
        // checked after the handshake, so fail instead of continuing.
        if (trustManagers.length != 1 || !(trustManagers[0] instanceof SpiffeTrustManager)) {
            throw new IllegalStateException("Expected a single SpiffeTrustManager");
        }
        return (SpiffeTrustManager) trustManagers[0];
    }

    private static SSLContext newSslContext(final SslContextOptions options) throws NoSuchAlgorithmException {
        if (StringUtils.isBlank(options.sslProtocol)) {
            options.sslProtocol = DEFAULT_SSL_PROTOCOL;
        }
        return SSLContext.getInstance(options.sslProtocol);
    }

    /**
     * Options for creating a new {@link SSLContext}.
     * <p>
     * <code>sslProtocol</code> The SSL Protocol. Default: TLSv1.2
     * <p>
     * <code>x509Source</code> An {@link DefaultX509Source} that provides the X.509 materials.
     * <p>
     * <code>acceptedSpiffeIdsSupplier</code> A supplier of a set of {@link SpiffeId} that will be accepted
     * for a secure socket connection.
     * <p>
     * <code>acceptAnySpiffeId</code> Flag that indicates that any {@link SpiffeId} will be accepted for a
     * secure socket connection. This config overrules the <code>acceptedSpiffeIdsSupplier</code> property.
     * <p>
     * <code>spiffeIdVerifier</code> A {@link SpiffeIdVerifier} that decides whether the {@link SpiffeId} of a peer
     * is accepted for a secure socket connection. It cannot be combined with <code>acceptedSpiffeIdsSupplier</code>
     * or <code>acceptAnySpiffeId</code>.
     * <p>
     * <code>revalidatePeerOnHandshake</code> Flag that makes the sockets and engines of the context validate the
     * peer after the initial handshake of each connection, including a handshake that resumes a session.
     * Default: true.
     */
    public static class SslContextOptions {

        private String sslProtocol;
        private X509Source x509Source;
        private Supplier<Set<SpiffeId>> acceptedSpiffeIdsSupplier;
        private boolean acceptAnySpiffeId;
        private SpiffeIdVerifier spiffeIdVerifier;
        private final boolean revalidatePeerOnHandshake;

        public SslContextOptions(
                final String sslProtocol,
                final X509Source x509Source,
                final Supplier<Set<SpiffeId>> acceptedSpiffeIdsSupplier,
                final boolean acceptAnySpiffeId) {
            this(sslProtocol, x509Source, acceptedSpiffeIdsSupplier, acceptAnySpiffeId, null);
        }

        public SslContextOptions(
                final String sslProtocol,
                final X509Source x509Source,
                final Supplier<Set<SpiffeId>> acceptedSpiffeIdsSupplier,
                final boolean acceptAnySpiffeId,
                final SpiffeIdVerifier spiffeIdVerifier) {
            this(sslProtocol, x509Source, acceptedSpiffeIdsSupplier, acceptAnySpiffeId, spiffeIdVerifier, true);
        }

        private SslContextOptions(
                final String sslProtocol,
                final X509Source x509Source,
                final Supplier<Set<SpiffeId>> acceptedSpiffeIdsSupplier,
                final boolean acceptAnySpiffeId,
                final SpiffeIdVerifier spiffeIdVerifier,
                final boolean revalidatePeerOnHandshake) {
            this.x509Source = x509Source;
            this.acceptedSpiffeIdsSupplier = acceptedSpiffeIdsSupplier;
            this.sslProtocol = sslProtocol;
            this.acceptAnySpiffeId = acceptAnySpiffeId;
            this.spiffeIdVerifier = spiffeIdVerifier;
            this.revalidatePeerOnHandshake = revalidatePeerOnHandshake;
        }

        public String getSslProtocol() {
            return sslProtocol;
        }

        public X509Source getX509Source() {
            return x509Source;
        }

        public Supplier<Set<SpiffeId>> getAcceptedSpiffeIdsSupplier() {
            return acceptedSpiffeIdsSupplier;
        }

        public boolean isAcceptAnySpiffeId() {
            return acceptAnySpiffeId;
        }

        public SpiffeIdVerifier getSpiffeIdVerifier() {
            return spiffeIdVerifier;
        }

        /**
         * Returns whether the peer is validated after the initial handshake of each connection, including a
         * handshake that resumes a session.
         *
         * @return true unless {@link SslContextOptionsBuilder#revalidatePeerOnHandshake(boolean)} was set to false
         */
        public boolean isRevalidatePeerOnHandshake() {
            return revalidatePeerOnHandshake;
        }

        public static SslContextOptionsBuilder builder() {
            return new SslContextOptionsBuilder();
        }

        public static class SslContextOptionsBuilder {
            private String sslProtocol;
            private X509Source x509Source;
            private Supplier<Set<SpiffeId>> acceptedSpiffeIdsSupplier;
            private boolean acceptAnySpiffeId;
            private SpiffeIdVerifier spiffeIdVerifier;
            private boolean revalidatePeerOnHandshake = true;

            SslContextOptionsBuilder() {
            }

            public SslContextOptionsBuilder sslProtocol(String sslProtocol) {
                this.sslProtocol = sslProtocol;
                return this;
            }

            public SslContextOptionsBuilder x509Source(X509Source x509Source) {
                this.x509Source = x509Source;
                return this;
            }

            public SslContextOptionsBuilder acceptedSpiffeIdsSupplier(
                    Supplier<Set<SpiffeId>> acceptedSpiffeIdsSupplier) {
                this.acceptedSpiffeIdsSupplier = acceptedSpiffeIdsSupplier;
                return this;
            }

            public SslContextOptionsBuilder acceptAnySpiffeId() {
                this.acceptAnySpiffeId = true;
                return this;
            }

            public SslContextOptionsBuilder spiffeIdVerifier(SpiffeIdVerifier spiffeIdVerifier) {
                this.spiffeIdVerifier = spiffeIdVerifier;
                return this;
            }

            /**
             * Sets whether the peer is validated after the initial handshake of each connection, including a
             * handshake that resumes a session. Default: true.
             * <p>
             * JSSE does not call the trust manager when it resumes a TLS session. When this is true, the sockets and
             * engines of the context apply the bundle, certificate path, validity period and SPIFFE ID checks to the
             * session's peer certificate chain before application data is exchanged. Session resumption remains
             * enabled. A server checks the client chain when the session has one, and rejects a session without one
             * only if it requires client authentication.
             * <p>
             * When this is false, the context is the TLS provider's own. A resumed connection is then not checked
             * against the current X.509 bundles, certificate validity period or SPIFFE ID policy: it relies on the
             * checks made when the session was first established.
             * <p>
             * When this is true:
             * <ul>
             * <li>A check can run more than once for a connection, so a {@link SpiffeIdVerifier} must not depend on
             * the number of calls.</li>
             * <li>The sockets, server sockets and engines wrap those of the TLS provider, and the context cannot be
             * initialized again. Libraries that check the class of the engine do not work with it: Jetty 10 and 12
             * negotiate ALPN only with engines of the JDK, so Jetty servers and clients that use ALPN, such as for
             * HTTP/2, must opt out.</li>
             * <li>An established connection is not checked again on its own. On a socket, a second explicit
             * {@link javax.net.ssl.SSLSocket#startHandshake()} checks the current session before the TLS provider's
             * handshake, so a peer that is no longer accepted is rejected without waiting for that handshake, which
             * the peer can delay by not reading, and checks a session the handshake installs when the provider
             * returns. New reads, writes and session lookups wait while a check runs, but not for the provider's
             * handshake. I/O already admitted to the delegate can continue.
             * A renegotiation that completes inside a read or a write is checked before the read returns its data
             * or the write returns, if it establishes a new session. Writes are checked per writing thread: a write
             * is not held back while another thread's read completes a renegotiation. An engine checks each new
             * session once, when it reports that a handshake finished or before the session's first application
             * data, and withholds peer identity and application data while the check runs. A TLS 1.3 KeyUpdate or
             * session ticket keeps the session and is not checked again. A renegotiation that establishes a new
             * session is checked. Whether a TLS 1.2 renegotiation that resumes the current session is checked again
             * depends on the JDK: from JDK 13 on, a server with session tickets installs a new session, which is
             * checked.</li>
             * <li>A rejected resumed handshake is not reported to the peer with a certificate alert. A server engine
             * makes the TLS provider queue a fatal {@code bad_record_mac} alert, so that the client drops the session.
             * The alert is sent only if the caller calls {@code wrap} again after the failure and sends its output,
             * as the {@link javax.net.ssl.SSLEngine} contract asks and Netty does. Other rejections close the
             * connection.</li>
             * <li>With SunJSSE, a client drops cached sessions negotiated with a certificate other than its current
             * SVID when a connection resumes one. After a rotation, the next connection still resumes with the old
             * SVID, which is accepted while it is valid, and the one after presents the new SVID in a full handshake.
             * Dropping a session also removes the cached entry for its server, which can hold a session negotiated
             * with the new SVID, so a rotation can cost one more full handshake. A client on another TLS provider can
             * keep resuming with the old SVID, like one that opted out, as Conscrypt 2.10.0 does. A server socket, or
             * the JDK's HttpsServer on JDK 17 and 21 with TLS 1.2, cannot make such clients drop a rejected session:
             * see the README for {@code jdk.tls.server.enableSessionTicketExtension}.</li>
             * </ul>
             * The setting applies to this side of a connection only.
             *
             * @param revalidatePeerOnHandshake false to rely on the checks of the first handshake of a session
             * @return this builder
             */
            public SslContextOptionsBuilder revalidatePeerOnHandshake(boolean revalidatePeerOnHandshake) {
                this.revalidatePeerOnHandshake = revalidatePeerOnHandshake;
                return this;
            }

            public SslContextOptions build() {
                return new SslContextOptions(
                        sslProtocol,
                        x509Source,
                        acceptedSpiffeIdsSupplier,
                        acceptAnySpiffeId,
                        spiffeIdVerifier,
                        revalidatePeerOnHandshake
                );
            }
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof SslContextOptions)) return false;
            SslContextOptions that = (SslContextOptions) o;
            return acceptAnySpiffeId == that.acceptAnySpiffeId
                    && revalidatePeerOnHandshake == that.revalidatePeerOnHandshake
                    && Objects.equals(sslProtocol, that.sslProtocol)
                    && Objects.equals(x509Source, that.x509Source)
                    && Objects.equals(acceptedSpiffeIdsSupplier, that.acceptedSpiffeIdsSupplier)
                    && Objects.equals(spiffeIdVerifier, that.spiffeIdVerifier);
        }

        @Override
        public int hashCode() {
            return Objects.hash(sslProtocol, x509Source, acceptedSpiffeIdsSupplier, acceptAnySpiffeId,
                    spiffeIdVerifier, revalidatePeerOnHandshake);
        }

        @Override
        public String toString() {
            return "SslContextOptions(" +
                    "sslProtocol=" + sslProtocol +
                    ", x509Source=" + x509Source +
                    ", acceptedSpiffeIdsSupplier=" + acceptedSpiffeIdsSupplier +
                    ", acceptAnySpiffeId=" + acceptAnySpiffeId +
                    ", spiffeIdVerifier=" + spiffeIdVerifier +
                    ", revalidatePeerOnHandshake=" + revalidatePeerOnHandshake +
                    ')';
        }
    }
}
