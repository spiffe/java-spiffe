package io.spiffe.provider;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.X509Source;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.opentest4j.TestAbortedException;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.Date;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Tests TLS session resumption with contexts created by {@link SpiffeSslContextFactory}.
 * <p>
 * By default, the peer is checked again after every handshake, so a resumed session is rejected after the
 * checking side's policy or trust changes, or after the peer's certificate expires. With
 * {@code revalidatePeerOnHandshake(false)}, a resumed handshake does not call the trust manager, and the bundle
 * source and the SPIFFE ID verifier are not consulted again.
 * <p>
 * Resumption is identified by the bundle source and verifier counters, and by an unchanged session creation time
 * where both sides complete the connection. Session IDs are not compared: a resumed TLS 1.3 session can have a
 * new one.
 */
class TlsSessionResumptionTest {

    static final TrustDomain DOMAIN = TrustDomain.parse("example.org");
    private static final int SOCKET_TIMEOUT_MILLIS = 10_000;
    // Leaves the first connection seconds of margin and bounds the wait for the expiry.
    static final int SHORT_LIFETIME_SECONDS = 6;
    private static final String MATRIX = "{0} {1} {2}";

    enum Role { SERVER_CHECKS_CLIENT, CLIENT_CHECKS_SERVER }

    enum Change { VERIFIER_NARROWED, TRUST_ANCHOR_REMOVED, PEER_LEAF_EXPIRED }

    // Every policy change on both protocols and roles. Expiry is covered at the validator boundary by
    // PeerRevalidatorTest, which needs no clock, and once end to end here, because that case waits for the clock.
    static Stream<Arguments> matrix() {
        Stream<Arguments> changes = Stream.of("TLSv1.2", "TLSv1.3").flatMap(protocol ->
                Stream.of(Role.values()).flatMap(role ->
                        Stream.of(Change.VERIFIER_NARROWED, Change.TRUST_ANCHOR_REMOVED)
                                .map(change -> Arguments.of(protocol, role, change))));
        return Stream.concat(changes,
                Stream.of(Arguments.of("TLSv1.3", Role.CLIENT_CHECKS_SERVER, Change.PEER_LEAF_EXPIRED)));
    }

    // Two peers with default options, of which one later changes its mind about the other.
    static final class Scenario {
        final Role role;
        final Peer client;
        final Peer server;
        final Peer checker;
        final Peer other;
        private final Instant shortNotAfter;

        Scenario(Authority authority, Role role, Change change) throws Exception {
            this.role = role;
            // Certificate validity has a granularity of one second.
            shortNotAfter = Instant.now().plusSeconds(SHORT_LIFETIME_SECONDS).truncatedTo(ChronoUnit.SECONDS);
            Instant longNotAfter = Instant.now().plus(1, ChronoUnit.HOURS);
            boolean expiry = change == Change.PEER_LEAF_EXPIRED;
            client = new Peer(authority, authority.issueSvid("client",
                    expiry && role == Role.SERVER_CHECKS_CLIENT ? shortNotAfter : longNotAfter));
            server = new Peer(authority, authority.issueSvid("server",
                    expiry && role == Role.CLIENT_CHECKS_SERVER ? shortNotAfter : longNotAfter));
            checker = role == Role.SERVER_CHECKS_CLIENT ? server : client;
            other = checker == server ? client : server;
        }

        // The first connection, which must succeed. If it failed after the short-lived leaf expired, setup or the
        // handshake took too long on this machine: the case is skipped instead of failed for an unrelated reason.
        // The check runs after the connection, because a slow handshake can outlast any margin checked before it.
        Connection connectFirst(SocketServer sockets, SSLContext clientContext, Change change) throws Exception {
            Connection first = sockets.connect(clientContext);
            if (change == Change.PEER_LEAF_EXPIRED && (first.clientFailure != null || first.serverFailure != null)) {
                assumeTrue(Instant.now().isBefore(shortNotAfter),
                        "the first connection ended after the short-lived leaf expired: client " + first.clientFailure
                                + ", server " + first.serverFailure);
            }
            first.assertSucceeded();
            return first;
        }

        void apply(Change change) throws InterruptedException {
            if (change == Change.VERIFIER_NARROWED) {
                checker.verifier = SpiffeIdVerifier.acceptId(SpiffeId.fromSegments(DOMAIN, "other"));
            } else if (change == Change.TRUST_ANCHOR_REMOVED) {
                checker.bundle = new X509Bundle(DOMAIN);
            } else {
                sleepUntil(shortNotAfter.plusSeconds(1));
                assertTrue(other.svid.getLeaf().getNotAfter().before(new Date()));
            }
        }

        void assertRejected(Connection connection) {
            Throwable rejection = role == Role.SERVER_CHECKS_CLIENT ? connection.serverFailure
                    : connection.clientFailure;
            assertTrue(rejection instanceof SSLHandshakeException, () -> "unexpected outcome: " + rejection);
        }
    }

    // The decided contract. Neither side configures re-validation.
    @ParameterizedTest(name = MATRIX)
    @MethodSource("matrix")
    void defaultOptions_resumedSessionIsCheckedAgainAndRejected(String protocol, Role role, Change change)
            throws Exception {
        Authority authority = new Authority();
        Scenario scenario = new Scenario(authority, role, change);

        SSLContext clientContext = scenario.client.newContext(protocol);
        try (SocketServer sockets = new SocketServer(scenario.server.newContext(protocol), protocol)) {
            Connection first = scenario.connectFirst(sockets, clientContext, change);
            assertEquals(protocol, first.client.getProtocol());
            Counts clientAfterFirst = new Counts(scenario.client);
            Counts serverAfterFirst = new Counts(scenario.server);

            scenario.apply(change);
            Connection resumed = sockets.connect(clientContext);

            scenario.assertRejected(resumed);
            int dataReadByChecker = role == Role.SERVER_CHECKS_CLIENT ? resumed.serverRead : resumed.clientRead;
            assertTrue(dataReadByChecker <= 0, "application data was read from a rejected peer");
            // The side that does not reject calls its trust manager exactly once more, for the check after the
            // handshake. A full handshake would add a second call, so this shows that the session was resumed.
            Counts other = new Counts(scenario.other);
            Counts otherAfterFirst = scenario.other == scenario.client ? clientAfterFirst : serverAfterFirst;
            assertEquals(otherAfterFirst.lookups + 1, other.lookups, "bundle lookups of the other side");
            assertEquals(otherAfterFirst.verifications + 1, other.verifications, "verifications of the other side");
            // The rejecting side fails path validation before it reaches the verifier, unless only the verifier
            // changed.
            Counts checkerAfterFirst = scenario.checker == scenario.client ? clientAfterFirst : serverAfterFirst;
            Counts checker = new Counts(scenario.checker);
            int verifierCalls = change == Change.VERIFIER_NARROWED ? 1 : 0;
            assertEquals(checkerAfterFirst.lookups + 1, checker.lookups, "bundle lookups of the checking side");
            assertEquals(checkerAfterFirst.verifications + verifierCalls, checker.verifications,
                    "verifications of the checking side");

            // A new client context has no session to offer. The trust manager rejects the full handshake.
            Connection fresh = sockets.connect(scenario.client.newContext(protocol));
            scenario.assertRejected(fresh);
            Counts freshChecker = new Counts(scenario.checker);
            assertEquals(checker.lookups + 1, freshChecker.lookups);
            assertEquals(checker.verifications + verifierCalls, freshChecker.verifications);
        }
    }

    private static final class Counts {
        final int lookups;
        final int verifications;

        Counts(Peer peer) {
            lookups = peer.bundleLookups.get();
            verifications = peer.verifications.get();
        }
    }

    // Characterizes the opt-out. These expectations are not the behavior of a context with default options.
    @ParameterizedTest(name = MATRIX)
    @MethodSource("matrix")
    void optOut_resumedSessionIsNotCheckedAgain(String protocol, Role role, Change change) throws Exception {
        Authority authority = new Authority();
        Scenario scenario = new Scenario(authority, role, change);

        SSLContext clientContext = scenario.client.newContext(protocol, false);
        try (SocketServer sockets = new SocketServer(scenario.server.newContext(protocol, false), protocol)) {
            Connection first = scenario.connectFirst(sockets, clientContext, change);
            assertEquals(protocol, first.client.getProtocol());
            assertChecks(scenario.client, 1, 1);
            assertChecks(scenario.server, 1, 1);

            scenario.apply(change);
            Connection resumed = sockets.connect(clientContext);

            resumed.assertSucceeded();
            assertEquals(first.client.getCreationTime(), resumed.client.getCreationTime());
            assertEquals(first.server.getCreationTime(), resumed.server.getCreationTime());
            assertChecks(scenario.client, 1, 1);
            assertChecks(scenario.server, 1, 1);

            // Control: a new client context has no session to offer, so the same change is enforced.
            Connection fresh = sockets.connect(scenario.client.newContext(protocol, false));
            scenario.assertRejected(fresh);
            assertChecks(scenario.checker, 2, change == Change.VERIFIER_NARROWED ? 2 : 1);
        }
    }

    // On a slow machine the first connection can outlast the short-lived leaf. The case is then skipped, not
    // failed. A verifier that returns only after the leaf expired stands in for the slow first handshake.
    @Test
    void firstConnectionThatOutlastsTheShortLivedLeaf_skipsTheCase() throws Exception {
        String protocol = "TLSv1.3";
        Scenario scenario = new Scenario(new Authority(), Role.CLIENT_CHECKS_SERVER, Change.PEER_LEAF_EXPIRED);
        scenario.checker.verifier = (id, chain) -> {
            try {
                sleepUntil(scenario.shortNotAfter.plusSeconds(1));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        try (SocketServer sockets = new SocketServer(scenario.server.newContext(protocol), protocol)) {
            assertThrows(TestAbortedException.class,
                    () -> scenario.connectFirst(sockets, scenario.client.newContext(protocol),
                            Change.PEER_LEAF_EXPIRED));
        }
    }

    private static void assertChecks(Peer peer, int bundleLookups, int verifications) {
        assertEquals(bundleLookups, peer.bundleLookups.get(), "bundle lookups");
        assertEquals(verifications, peer.verifications.get(), "verifications");
    }

    static void sleepUntil(Instant instant) throws InterruptedException {
        long delay;
        while ((delay = instant.toEpochMilli() - System.currentTimeMillis()) > 0) {
            Thread.sleep(delay);
        }
    }

    static final class Connection {
        SSLSession client;
        SSLSession server;
        // The byte each side read. Zero or less means that it read no application data.
        volatile int clientRead;
        volatile int serverRead;
        Throwable clientFailure;
        Throwable serverFailure;

        void assertSucceeded() {
            if (clientFailure != null || serverFailure != null) {
                throw new AssertionError("connection failed, client: " + clientFailure + ", server: " + serverFailure,
                        clientFailure != null ? clientFailure : serverFailure);
            }
            assertEquals(1, serverRead, "request");
            assertEquals(2, clientRead, "response");
        }
    }

    // Accepts mutual TLS connections and exchanges one byte in each direction.
    static final class SocketServer implements AutoCloseable {
        private final SSLServerSocket listener;
        private final ExecutorService executor = Executors.newSingleThreadExecutor();
        private final String protocol;

        SocketServer(SSLContext context, String protocol) throws IOException {
            this.protocol = protocol;
            listener = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(0, 1, InetAddress.getLoopbackAddress());
            listener.setSoTimeout(SOCKET_TIMEOUT_MILLIS);
            listener.setEnabledProtocols(new String[]{protocol});
            listener.setNeedClientAuth(true);
        }

        Connection connect(SSLContext clientContext) throws Exception {
            Connection connection = new Connection();
            Future<?> server = executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(SOCKET_TIMEOUT_MILLIS);
                    socket.startHandshake();
                    connection.serverRead = socket.getInputStream().read();
                    if (connection.serverRead == 1) {
                        socket.getOutputStream().write(2);
                    }
                    connection.server = socket.getSession();
                }
                return null;
            });
            try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
                socket.setSoTimeout(SOCKET_TIMEOUT_MILLIS);
                socket.setEnabledProtocols(new String[]{protocol});
                socket.startHandshake();
                socket.getOutputStream().write(1);
                // Reading application data also processes the TLS 1.3 session tickets that precede it.
                connection.clientRead = socket.getInputStream().read();
                connection.client = socket.getSession();
            } catch (IOException e) {
                connection.clientFailure = e;
            }
            try {
                server.get(SOCKET_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
            } catch (ExecutionException e) {
                connection.serverFailure = e.getCause();
            }
            return connection;
        }

        @Override
        public void close() throws IOException {
            executor.shutdownNow();
            listener.close();
        }
    }

    static final class Authority {
        private final KeyPair keyPair;
        private final X509Certificate certificate;
        private int serial = 1;

        Authority() throws Exception {
            keyPair = newKeyPair();
            JcaX509v3CertificateBuilder builder = builder("CN=Root", keyPair, Instant.now().plus(1, ChronoUnit.HOURS));
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
            builder.addExtension(Extension.subjectAlternativeName, false, uriSan(DOMAIN.toIdString()));
            certificate = sign(builder);
        }

        X509Svid issueSvid(String name, Instant notAfter) throws Exception {
            return issueSvid(name, notAfter, newKeyPair());
        }

        X509Svid issueSvid(String name, Instant notAfter, KeyPair leafKeys) throws Exception {
            JcaX509v3CertificateBuilder builder = builder("CN=" + name, leafKeys, notAfter);
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            builder.addExtension(Extension.subjectAlternativeName, false,
                    uriSan(SpiffeId.fromSegments(DOMAIN, name).toString()));
            return X509Svid.parseRaw(sign(builder).getEncoded(), leafKeys.getPrivate().getEncoded());
        }

        private JcaX509v3CertificateBuilder builder(String subject, KeyPair subjectKeys, Instant notAfter) {
            return new JcaX509v3CertificateBuilder(new X500Name("CN=Root"), BigInteger.valueOf(serial++),
                    Date.from(Instant.now().minus(1, ChronoUnit.HOURS)), Date.from(notAfter),
                    new X500Name(subject), subjectKeys.getPublic());
        }

        private X509Certificate sign(JcaX509v3CertificateBuilder builder) throws Exception {
            return new JcaX509CertificateConverter().getCertificate(
                    builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())));
        }

        private static GeneralNames uriSan(String uri) {
            return new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, uri));
        }

        private static KeyPair newKeyPair() throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        }
    }

    // An X.509 source with replaceable bundle and verification policy that counts how often each is consulted.
    static final class Peer implements X509Source {
        final AtomicInteger bundleLookups = new AtomicInteger();
        final AtomicInteger verifications = new AtomicInteger();
        // Tests can rotate it.
        volatile X509Svid svid;
        volatile X509Bundle bundle;
        volatile SpiffeIdVerifier verifier = SpiffeIdVerifier.acceptAny();

        Peer(Authority authority, X509Svid svid) {
            this.svid = svid;
            this.bundle = new X509Bundle(DOMAIN, Collections.singleton(authority.certificate));
        }

        // A context with default options.
        SSLContext newContext(String protocol) throws Exception {
            return SpiffeSslContextFactory.getSslContext(options(protocol).build());
        }

        // A context with default options, or one that opts out of checking the peer again.
        SSLContext newContext(String protocol, boolean revalidate) throws Exception {
            SpiffeSslContextFactory.SslContextOptions.SslContextOptionsBuilder options = options(protocol);
            if (!revalidate) {
                options.revalidatePeerOnHandshake(false);
            }
            return SpiffeSslContextFactory.getSslContext(options.build());
        }

        SpiffeSslContextFactory.SslContextOptions.SslContextOptionsBuilder options(String protocol) {
            return SpiffeSslContextFactory.SslContextOptions.builder()
                    .sslProtocol(protocol)
                    .x509Source(this)
                    .spiffeIdVerifier((id, chain) -> {
                        verifications.incrementAndGet();
                        verifier.verify(id, chain);
                    });
        }

        @Override
        public X509Svid getX509Svid() {
            return svid;
        }

        @Override
        public X509Bundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
            bundleLookups.incrementAndGet();
            return bundle.getBundleForTrustDomain(trustDomain);
        }

        @Override
        public void close() {
        }
    }
}
