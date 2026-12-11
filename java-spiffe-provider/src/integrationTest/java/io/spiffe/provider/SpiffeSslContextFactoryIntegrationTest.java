package io.spiffe.provider;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.provider.SpiffeSslContextFactory.SslContextOptions;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.X509Source;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * TLS through {@link SpiffeSslContextFactory} with X.509-SVIDs and bundles from a real SPIRE agent.
 * <p>
 * Requires a Workload API at {@code SPIFFE_ENDPOINT_SOCKET} and a registration entry for this process with the
 * SPIFFE ID {@code spiffe://example.org/myservice}, as set up by {@code .github/workflows/scripts/integration-tests.sh}.
 * The rotation tests need a short X.509-SVID TTL on that entry, and are skipped otherwise.
 * <p>
 * Both ends of each connection are in this process and use the same SVID, each through its own {@link Party}, which
 * counts the trust decisions of that end. A full handshake on an end that checks its peer again makes two bundle
 * lookups (the trust manager during the handshake, and the check after it); a resumed handshake makes one, because
 * JSSE does not call the trust manager when it resumes a session.
 */
class SpiffeSslContextFactoryIntegrationTest {

    private static final SpiffeId WORKLOAD = SpiffeId.parse("spiffe://example.org/myservice");
    private static final TrustDomain DOMAIN = WORKLOAD.getTrustDomain();
    private static final SpiffeId OTHER = SpiffeId.parse("spiffe://example.org/other");
    private static final int TIMEOUT_MILLIS = 10_000;
    private static final byte REQUEST = 1;
    // The rotation tests wait for SPIRE to rotate the SVID; longer TTLs would make them too slow.
    private static final Duration MAX_ROTATION_TTL = Duration.ofMinutes(2);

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

    // ----------------------------------------------------------------------------------------------------------
    // mTLS and resumption
    // ----------------------------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void sockets_mutualTls_resumedHandshakeIsCheckedAgainAndAccepted(String protocol) throws Exception {
        StableSvid.run(source, () -> {
            Party client = new Party();
            Party server = new Party();
            SSLContext clientContext = client.context(protocol, true);
            try (Sockets sockets = new Sockets(server.context(protocol, true), protocol)) {
                int full = server.bundleLookups.get();
                Exchange first = sockets.exchange(clientContext);
                first.assertSucceeded();
                assertEquals(WORKLOAD, first.peerOfServer);
                assertEquals(WORKLOAD, first.peerOfClient);
                assertEquals(protocol, first.clientProtocol);
                assertTrue(first.clientSocket instanceof RevalidatingSslSocket, String.valueOf(first.clientSocket));
                full = server.bundleLookups.get() - full;

                int resumed = server.bundleLookups.get();
                Exchange second = sockets.exchange(clientContext);
                second.assertSucceeded();
                assertEquals(WORKLOAD, second.peerOfServer);
                resumed = server.bundleLookups.get() - resumed;

                assertEquals(2, full, "a full handshake is checked by the trust manager and again after it");
                StableSvid.assertResumed(resumed < full, "the second connection made a full handshake");
                assertEquals(1, resumed, "a resumed handshake is checked once, after it");
            }
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void engines_mutualTls_resumedHandshakeIsCheckedAgainAndAccepted(String protocol) throws Exception {
        StableSvid.run(source, () -> {
            Party client = new Party();
            Party server = new Party();
            SSLContext clientContext = client.context(protocol, true);
            SSLContext serverContext = server.context(protocol, true);

            int full = server.bundleLookups.get();
            Engines first = new Engines(clientContext, serverContext, protocol).exchange();
            first.assertSucceeded();
            assertTrue(first.server.engine instanceof RevalidatingSslEngine);
            assertEquals(WORKLOAD, peerOf(first.server.engine.getSession()));
            assertEquals(WORKLOAD, peerOf(first.client.engine.getSession()));
            full = server.bundleLookups.get() - full;

            int resumed = server.bundleLookups.get();
            Engines second = new Engines(clientContext, serverContext, protocol).exchange();
            second.assertSucceeded();
            assertEquals(WORKLOAD, peerOf(second.server.engine.getSession()));
            resumed = server.bundleLookups.get() - resumed;

            assertTrue(resumed >= 1, "the resumed handshake was not checked");
            StableSvid.assertResumed(resumed < full, "the second connection made a full handshake");
            assertEquals(full - 1, resumed, "the resumed handshake skips exactly the trust manager call of JSSE");
        });
    }

    // ----------------------------------------------------------------------------------------------------------
    // Rejection after an authorization or trust change
    // ----------------------------------------------------------------------------------------------------------

    @ParameterizedTest(name = "{0} {1} {2}")
    @CsvSource({
            "TLSv1.2, socket, server", "TLSv1.2, socket, client", "TLSv1.2, engine, server", "TLSv1.2, engine, client",
            "TLSv1.3, socket, server", "TLSv1.3, socket, client", "TLSv1.3, engine, server", "TLSv1.3, engine, client",
    })
    void resumedHandshake_isRejected_afterAuthorizationChange(String protocol, String transport, String checker)
            throws Exception {
        StableSvid.run(source, () -> {
            Party client = new Party();
            Party server = new Party();
            Party checking = checker.equals("server") ? server : client;
            SSLContext clientContext = client.context(protocol, true);
            SSLContext serverContext = server.context(protocol, true);
            Rejection rejection = new Rejection(transport, protocol, clientContext, serverContext);
            rejection.first();

            checking.verifier = SpiffeIdVerifier.acceptId(OTHER);
            int lookups = checking.bundleLookups.get();
            int verifications = checking.verifications.get();
            rejection.resumedIsRejectedBy(checker);
            assertEquals(1, checking.bundleLookups.get() - lookups, "the session was not resumed");
            assertEquals(1, checking.verifications.get() - verifications);
        });
    }

    @ParameterizedTest(name = "{0} {1} {2}")
    @CsvSource({
            "TLSv1.2, socket, server", "TLSv1.2, socket, client", "TLSv1.2, engine, server", "TLSv1.2, engine, client",
            "TLSv1.3, socket, server", "TLSv1.3, socket, client", "TLSv1.3, engine, server", "TLSv1.3, engine, client",
    })
    void resumedHandshake_isRejected_afterTrustChange(String protocol, String transport, String checker)
            throws Exception {
        StableSvid.run(source, () -> {
            Party client = new Party();
            Party server = new Party();
            Party checking = checker.equals("server") ? server : client;
            SSLContext clientContext = client.context(protocol, true);
            SSLContext serverContext = server.context(protocol, true);
            Rejection rejection = new Rejection(transport, protocol, clientContext, serverContext);
            rejection.first();

            // The SPIRE authority that signed the peer is no longer trusted.
            checking.bundleOverride = new X509Bundle(DOMAIN, Collections.singleton(unrelatedAuthority()));
            int lookups = checking.bundleLookups.get();
            int verifications = checking.verifications.get();
            rejection.resumedIsRejectedBy(checker);
            assertEquals(1, checking.bundleLookups.get() - lookups, "the session was not resumed");
            assertEquals(0, checking.verifications.get() - verifications, "path validation fails before the verifier");
        });
    }

    // ----------------------------------------------------------------------------------------------------------
    // Opting out
    // ----------------------------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void optOut_resumedHandshakeIsNotChecked_andAFullHandshakeIs(String protocol) throws Exception {
        Party client = new Party();
        Party server = new Party();
        SSLContext clientContext = client.context(protocol, true);
        SSLContext serverContext = server.context(protocol, false);
        assertFalse(serverContext.createSSLEngine() instanceof RevalidatingSslEngine);
        try (Sockets sockets = new Sockets(serverContext, protocol)) {
            sockets.exchange(clientContext).assertSucceeded();

            // Without the check, a resumed session is accepted although the policy no longer accepts the peer.
            server.verifier = SpiffeIdVerifier.acceptId(OTHER);
            int lookups = server.bundleLookups.get();
            Exchange resumed = sockets.exchange(clientContext);
            resumed.assertSucceeded();
            assertEquals(0, server.bundleLookups.get() - lookups, "the opt-out checks only full handshakes");
            assertFalse(resumed.serverSocket instanceof RevalidatingSslSocket, String.valueOf(resumed.serverSocket));

            // A full handshake still calls the trust manager, which rejects.
            Exchange full = sockets.exchange(new Party().context(protocol, true));
            assertTrue(full.serverFailure instanceof SSLHandshakeException, () -> "unexpected: " + full);
        }
    }

    // ----------------------------------------------------------------------------------------------------------
    // SVID rotation
    // ----------------------------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void svidRotation_reconnectsAreCheckedAndAccepted(String protocol) throws Exception {
        assumeShortSvidTtl();
        Party client = new Party();
        Party server = new Party();
        SSLContext clientContext = client.context(protocol, true);
        try (Sockets sockets = new Sockets(server.context(protocol, true), protocol)) {
            Exchange first = sockets.exchange(clientContext);
            first.assertSucceeded();
            BigInteger before = first.leafOfClient.getSerialNumber();

            X509Svid rotated = awaitRotationFrom(before);

            // Both ends share the rotated SVID. JDK 17 and 21 resume the cached session, which still carries the old,
            // unexpired SVID, and check it again. JDK 25 does not resume a session once the server's own certificate
            // changed, and makes a full handshake with the rotated SVID instead.
            int lookups = server.bundleLookups.get();
            Exchange reconnect = sockets.exchange(clientContext);
            reconnect.assertSucceeded();
            int checks = server.bundleLookups.get() - lookups;
            BigInteger seen = reconnect.leafSeenByServer.getSerialNumber();
            if (checks == 1) {
                assertEquals(before, seen, "a resumed session carries the SVID of its full handshake");
            } else {
                assertEquals(2, checks, "a full handshake is checked by the trust manager and again after it");
                assertEquals(rotated.getLeaf().getSerialNumber(), seen);
            }

            // The client dropped a session with its old SVID, so its next connection presents the rotated one.
            Exchange again = sockets.exchange(clientContext);
            again.assertSucceeded();
            assertEquals(rotated.getLeaf().getSerialNumber(), again.leafSeenByServer.getSerialNumber());

            // A new client context has no session to offer and presents the rotated SVID.
            Exchange fresh = sockets.exchange(new Party().context(protocol, true));
            fresh.assertSucceeded();
            assertEquals(rotated.getLeaf().getSerialNumber(), fresh.leafSeenByServer.getSerialNumber());
        }
    }

    /**
     * Once a client's SVID expired, the server rejects the session it resumes. The client must present its rotated
     * SVID by the second reconnect: the server must accept the leaf that SPIRE currently issues, by serial, and not
     * the expired one. A client from these contexts drops the session on its own. A server engine also
     * sends a fatal alert, which makes any client drop it, including one that opted out. All cases wait for the same
     * expiry.
     */
    @Test
    void svidExpiry_clientsPresentTheRotatedSvidByTheSecondReconnect() throws Exception {
        assumeShortSvidTtl();
        List<Recovery> cases = new ArrayList<>();
        for (String protocol : new String[]{"TLSv1.2", "TLSv1.3"}) {
            cases.add(new Recovery(protocol, "socket", true));
            cases.add(new Recovery(protocol, "engine", true));
            cases.add(new Recovery(protocol, "engine", false));
        }
        try {
            Instant expiry = Instant.EPOCH;
            for (Recovery recovery : cases) {
                Outcome first = recovery.connect();
                assertTrue(first.serverReadData && first.clientGotEcho && first.leaf != null,
                        () -> recovery + ", first connection: " + first);
                recovery.firstLeaf = first.leaf;
                Instant notAfter = recovery.firstLeaf.getNotAfter().toInstant();
                expiry = notAfter.isAfter(expiry) ? notAfter : expiry;
            }
            sleepUntil(expiry.plusSeconds(1));

            List<String> lockedOut = new ArrayList<>();
            List<String> acceptedTooEarly = new ArrayList<>();
            for (Recovery recovery : cases) {
                List<String> outcomes = new ArrayList<>();
                BigInteger expired = recovery.firstLeaf.getSerialNumber();
                for (int i = 0; i < 3; i++) {
                    // SPIRE can rotate again during a connection: either serial is the current SVID.
                    BigInteger currentBefore = source.getX509Svid().getLeaf().getSerialNumber();
                    Outcome outcome = recovery.connect();
                    BigInteger currentAfter = source.getX509Svid().getLeaf().getSerialNumber();
                    outcomes.add(outcome + " (expired leaf " + expired + ", current " + currentAfter + ")");
                    if (i == 0) {
                        // The first reconnect resumes the session of the expired leaf, unless the client already
                        // dropped it: the server must not read any of its data unless it presents the current SVID.
                        if (readDataWithoutTheCurrentSvid(outcome, expired, currentBefore, currentAfter)) {
                            acceptedTooEarly.add(recovery + ": " + outcomes);
                        }
                    } else if (!recovered(outcome, expired, currentBefore, currentAfter)) {
                        lockedOut.add(recovery + ": " + outcomes);
                    }
                }
            }
            assertTrue(acceptedTooEarly.isEmpty(),
                    () -> "the server read data of the first reconnect after the expiry without the current SVID: "
                            + acceptedTooEarly);
            assertTrue(lockedOut.isEmpty(), () -> "clients locked out after their SVID expired: " + lockedOut);
        } finally {
            for (Recovery recovery : cases) {
                recovery.close();
            }
        }
    }

    // Whether the server read any data of a connection whose client did not present the current SVID: one read
    // byte is enough, whatever happened to the echo.
    static boolean readDataWithoutTheCurrentSvid(Outcome outcome, BigInteger expired, BigInteger... current) {
        return outcome.serverReadData && !presentsTheCurrentSvid(outcome, expired, current);
    }

    // Whether the connection recovered: the server read the request from a client with the current SVID, and the
    // client received the echo.
    static boolean recovered(Outcome outcome, BigInteger expired, BigInteger... current) {
        return outcome.serverReadData && outcome.serverReadRequest && outcome.clientGotEcho
                && presentsTheCurrentSvid(outcome, expired, current);
    }

    private static boolean presentsTheCurrentSvid(Outcome outcome, BigInteger expired, BigInteger... current) {
        if (outcome.leaf == null || outcome.leaf.getSerialNumber().equals(expired)) {
            return false;
        }
        return Arrays.asList(current).contains(outcome.leaf.getSerialNumber());
    }

    /** What one connection of {@link Recovery} did. */
    static final class Outcome {
        // The server read at least one byte of the client's data, and whether that was the request.
        final boolean serverReadData;
        final boolean serverReadRequest;
        // The leaf the server recorded for the client when it read, or null if it recorded none.
        final X509Certificate leaf;
        final boolean clientGotEcho;
        final Throwable failure;

        Outcome(boolean serverReadData, boolean serverReadRequest, X509Certificate leaf, boolean clientGotEcho,
                Throwable failure) {
            this.serverReadData = serverReadData;
            this.serverReadRequest = serverReadRequest;
            this.leaf = leaf;
            this.clientGotEcho = clientGotEcho;
            this.failure = failure;
        }

        @Override
        public String toString() {
            return "serverReadData=" + serverReadData + ", serverReadRequest=" + serverReadRequest + ", leaf="
                    + (leaf == null ? null : leaf.getSerialNumber()) + ", clientGotEcho=" + clientGotEcho
                    + ", failure=" + failure;
        }
    }

    /** Connections from one client context to one server context, over sockets or engines. */
    private static final class Recovery implements AutoCloseable {
        final String protocol;
        final String transport;
        final boolean clientRevalidates;
        final SSLContext clientContext;
        final SSLContext serverContext;
        final Sockets sockets;
        X509Certificate firstLeaf;

        Recovery(String protocol, String transport, boolean clientRevalidates) throws Exception {
            this.protocol = protocol;
            this.transport = transport;
            this.clientRevalidates = clientRevalidates;
            clientContext = new Party().context(protocol, clientRevalidates);
            serverContext = new Party().context(protocol, true);
            sockets = transport.equals("socket") ? new Sockets(serverContext, protocol) : null;
        }

        // What the server read and recorded, and whether the client got the echo.
        Outcome connect() throws Exception {
            if (sockets != null) {
                Exchange exchange = sockets.exchange(clientContext);
                Throwable failure = exchange.serverFailure != null ? exchange.serverFailure : exchange.clientFailure;
                return new Outcome(exchange.serverRead >= 0, exchange.serverRead == REQUEST, exchange.leafSeenByServer,
                        exchange.clientRead == REQUEST, failure);
            }
            Engines engines = new Engines(clientContext, serverContext, protocol).exchange().deliverTheRest();
            boolean serverReadData = engines.server.received > 0;
            X509Certificate leaf = null;
            if (serverReadData) {
                try {
                    leaf = (X509Certificate) engines.server.engine.getSession().getPeerCertificates()[0];
                } catch (SSLPeerUnverifiedException e) {
                    // Data without a peer: the outcome has no leaf.
                }
            }
            Throwable failure = engines.server.failure != null ? engines.server.failure : engines.client.failure;
            return new Outcome(serverReadData, serverReadData, leaf, engines.client.received > 0, failure);
        }

        @Override
        public void close() throws IOException {
            if (sockets != null) {
                sockets.close();
            }
        }

        @Override
        public String toString() {
            return protocol + " " + transport + " server, " + (clientRevalidates ? "default" : "opt-out") + " client";
        }
    }

    /**
     * Known issue, documented: a server socket cannot send the alert that makes a client drop a rejected session,
     * and from JDK 13 on SunJSSE servers issue stateless tickets that the rejection cannot revoke. A client that does
     * not drop the session on its own, here one that opted out, keeps offering it after its SVID expired until it
     * expires from the client's cache. The README tells such servers to run with
     * {@code -Djdk.tls.server.enableSessionTicketExtension=false}. Opt-in with {@code -Pspiffe.it.knownIssues=true};
     * expected to fail on JDK 17 and 21 without that property. It passes on JDK 25, which does not resume a session
     * once the server's own certificate changed: both ends share one SVID here, so the server has rotated too.
     */
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    @EnabledIfSystemProperty(named = "spiffe.it.knownIssues", matches = "true")
    void knownIssue_svidExpiry_optOutClientOfAServerSocket_fallsBackToAFullHandshake(String protocol)
            throws Exception {
        assumeShortSvidTtl();
        try (Recovery recovery = new Recovery(protocol, "socket", false)) {
            Outcome first = recovery.connect();
            assertTrue(first.serverReadData && first.clientGotEcho && first.leaf != null, first::toString);
            recovery.firstLeaf = first.leaf;
            sleepUntil(recovery.firstLeaf.getNotAfter().toInstant().plusSeconds(1));

            BigInteger expired = recovery.firstLeaf.getSerialNumber();
            List<String> outcomes = new ArrayList<>();
            boolean lockedOut = false;
            for (int i = 0; i < 3; i++) {
                BigInteger currentBefore = source.getX509Svid().getLeaf().getSerialNumber();
                Outcome outcome = recovery.connect();
                BigInteger currentAfter = source.getX509Svid().getLeaf().getSerialNumber();
                outcomes.add(outcome.toString());
                lockedOut |= i > 0 && !recovered(outcome, expired, currentBefore, currentAfter);
            }
            assertFalse(lockedOut, "the client stays locked out after its SVID expired: " + outcomes);
        }
    }

    // ----------------------------------------------------------------------------------------------------------
    // Helpers
    // ----------------------------------------------------------------------------------------------------------

    /** One end of a connection: SPIRE's SVID and bundle, a verifier and bundle that tests can change, counters. */
    private static final class Party implements X509Source {
        final AtomicInteger bundleLookups = new AtomicInteger();
        final AtomicInteger verifications = new AtomicInteger();
        volatile SpiffeIdVerifier verifier = SpiffeIdVerifier.acceptId(WORKLOAD);
        volatile X509Bundle bundleOverride;

        SSLContext context(String protocol, boolean revalidate) throws Exception {
            return SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
                    .sslProtocol(protocol)
                    .x509Source(this)
                    .spiffeIdVerifier((id, chain) -> {
                        verifications.incrementAndGet();
                        verifier.verify(id, chain);
                    })
                    .revalidatePeerOnHandshake(revalidate)
                    .build());
        }

        @Override
        public X509Svid getX509Svid() {
            return source.getX509Svid();
        }

        @Override
        public X509Bundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
            bundleLookups.incrementAndGet();
            X509Bundle override = bundleOverride;
            return override != null ? override.getBundleForTrustDomain(trustDomain)
                    : source.getBundleForTrustDomain(trustDomain);
        }

        @Override
        public void close() {
        }
    }

    /** A first connection that succeeds, then a resumed one that the checking end must reject. */
    private static final class Rejection {
        final String transport;
        final String protocol;
        final SSLContext clientContext;
        final SSLContext serverContext;

        Rejection(String transport, String protocol, SSLContext clientContext, SSLContext serverContext) {
            this.transport = transport;
            this.protocol = protocol;
            this.clientContext = clientContext;
            this.serverContext = serverContext;
        }

        private Sockets sockets;

        void first() throws Exception {
            if (transport.equals("socket")) {
                sockets = new Sockets(serverContext, protocol);
                sockets.exchange(clientContext).assertSucceeded();
            } else {
                new Engines(clientContext, serverContext, protocol).exchange().assertSucceeded();
            }
        }

        void resumedIsRejectedBy(String checker) throws Exception {
            boolean server = checker.equals("server");
            if (transport.equals("socket")) {
                try (Sockets s = sockets) {
                    Exchange resumed = s.exchange(clientContext);
                    Throwable failure = server ? resumed.serverFailure : resumed.clientFailure;
                    // What must hold however the peer was rejected comes first: it is checked on every attempt.
                    assertTrue(failure instanceof SSLHandshakeException, () -> "unexpected: " + resumed);
                    int read = server ? resumed.serverRead : resumed.clientRead;
                    assertTrue(read <= 0, "application data was read from a rejected peer");
                    assertRejectedByTheCheckAfterAResumption(failure);
                }
            } else {
                Engines resumed = new Engines(clientContext, serverContext, protocol).exchange();
                End rejecting = server ? resumed.server : resumed.client;
                assertTrue(rejecting.failure instanceof SSLHandshakeException, () -> "unexpected: " + rejecting.failure);
                assertEquals(0, rejecting.received, "application data was returned from a rejected peer");
                assertRejectedByTheCheckAfterAResumption(rejecting.failure);
            }
        }

        // The premise of the scenario: the connection resumed, so the check after the handshake rejected the peer.
        // After a full handshake the trust manager rejects it during the handshake, with another message.
        private static void assertRejectedByTheCheckAfterAResumption(Throwable failure) {
            StableSvid.assertResumed(
                    String.valueOf(failure.getMessage()).startsWith("Peer validation after the TLS handshake failed"),
                    "the peer was not rejected by the check after a resumed handshake: " + failure.getMessage());
        }
    }

    /** Outcome of one socket connection. */
    private static final class Exchange {
        volatile int serverRead = -2;
        volatile int clientRead = -2;
        volatile Throwable serverFailure;
        volatile Throwable clientFailure;
        volatile SpiffeId peerOfServer;
        volatile SpiffeId peerOfClient;
        volatile X509Certificate leafSeenByServer;
        volatile X509Certificate leafOfClient;
        volatile String clientProtocol;
        volatile SSLSocket clientSocket;
        volatile SSLSocket serverSocket;

        void assertSucceeded() {
            assertNull(serverFailure, () -> "server failed: " + this);
            assertNull(clientFailure, () -> "client failed: " + this);
            assertEquals(REQUEST, serverRead);
            assertEquals(REQUEST, clientRead);
        }

        @Override
        public String toString() {
            return "serverRead=" + serverRead + ", clientRead=" + clientRead + ", serverFailure=" + serverFailure
                    + ", clientFailure=" + clientFailure;
        }
    }

    /** An echo server for one request per connection. Uses only the streams, so handshakes start implicitly. */
    private static final class Sockets implements AutoCloseable {
        private final SSLServerSocket listener;
        private final String protocol;

        Sockets(SSLContext context, String protocol) throws IOException {
            this.protocol = protocol;
            listener = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(0, 5, InetAddress.getLoopbackAddress());
            listener.setSoTimeout(TIMEOUT_MILLIS);
            listener.setEnabledProtocols(new String[]{protocol});
            listener.setNeedClientAuth(true);
        }

        Exchange exchange(SSLContext clientContext) throws Exception {
            Exchange exchange = new Exchange();
            BlockingQueue<Boolean> serverDone = new ArrayBlockingQueue<>(1);
            Thread server = new Thread(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    exchange.serverSocket = socket;
                    socket.setSoTimeout(TIMEOUT_MILLIS);
                    exchange.serverRead = socket.getInputStream().read();
                    if (exchange.serverRead >= 0) {
                        // Recorded for any data the server read, not only for the request.
                        SSLSession session = socket.getSession();
                        exchange.leafSeenByServer = (X509Certificate) session.getPeerCertificates()[0];
                        exchange.peerOfServer = peerOf(session);
                    }
                    if (exchange.serverRead == REQUEST) {
                        socket.getOutputStream().write(REQUEST);
                        socket.getOutputStream().flush();
                        socket.getInputStream().read();   // until the client closes
                    }
                } catch (Exception e) {
                    exchange.serverFailure = e;
                } finally {
                    serverDone.add(Boolean.TRUE);
                }
            }, "integration-test-server");
            server.setDaemon(true);
            server.start();
            try (SSLSocket socket = (SSLSocket) clientContext.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
                exchange.clientSocket = socket;
                socket.setSoTimeout(TIMEOUT_MILLIS);
                socket.setEnabledProtocols(new String[]{protocol});
                socket.getOutputStream().write(REQUEST);
                socket.getOutputStream().flush();
                exchange.clientRead = socket.getInputStream().read();
                if (exchange.clientRead == REQUEST) {
                    SSLSession session = socket.getSession();
                    exchange.clientProtocol = session.getProtocol();
                    exchange.peerOfClient = peerOf(session);
                    exchange.leafOfClient = (X509Certificate) session.getLocalCertificates()[0];
                }
            } catch (Exception e) {
                exchange.clientFailure = e;
            }
            assertTrue(serverDone.poll(TIMEOUT_MILLIS * 2L, TimeUnit.MILLISECONDS) != null, "server did not finish");
            return exchange;
        }

        @Override
        public void close() throws IOException {
            listener.close();
        }
    }

    /** One end of an in-memory engine connection. */
    private static final class End {
        final SSLEngine engine;
        final ByteBuffer inbound = ByteBuffer.allocate(1 << 18);
        final ByteBuffer application = ByteBuffer.allocate(1 << 16);
        boolean sent;
        int received;
        Exception failure;

        End(SSLEngine engine) {
            this.engine = engine;
        }

        private void runTasks() {
            Runnable task;
            while ((task = engine.getDelegatedTask()) != null) {
                task.run();
            }
        }

        // Handshake messages first; one byte of application data once the handshake allows it.
        byte[] produce() throws Exception {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteBuffer destination = ByteBuffer.allocate(1 << 17);
            for (int i = 0; i < 50; i++) {
                HandshakeStatus status = engine.getHandshakeStatus();
                ByteBuffer source;
                if (status == HandshakeStatus.NEED_WRAP) {
                    source = ByteBuffer.allocate(0);
                } else if (!sent && status == HandshakeStatus.NOT_HANDSHAKING) {
                    source = ByteBuffer.wrap(new byte[]{REQUEST});
                } else {
                    break;
                }
                ((Buffer) destination).clear();
                SSLEngineResult result = engine.wrap(source, destination);
                sent |= result.bytesConsumed() > 0;
                runTasks();
                out.write(destination.array(), 0, destination.position());
                if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
                    break;
                }
            }
            return out.toByteArray();
        }

        void consume(byte[] bytes) throws Exception {
            inbound.put(bytes);
            ((Buffer) inbound).flip();
            try {
                while (inbound.hasRemaining()) {
                    int position = inbound.position();
                    SSLEngineResult result = engine.unwrap(inbound, application);
                    received += result.bytesProduced();
                    runTasks();
                    if (result.getStatus() != SSLEngineResult.Status.OK || inbound.position() == position) {
                        break;
                    }
                }
            } finally {
                inbound.compact();
            }
        }
    }

    /** A mutual TLS exchange between two engines in memory, stopping at the first failure. */
    private static final class Engines {
        final End client;
        final End server;

        Engines(SSLContext clientContext, SSLContext serverContext, String protocol) {
            SSLEngine clientEngine = clientContext.createSSLEngine("localhost", 443);
            clientEngine.setUseClientMode(true);
            clientEngine.setEnabledProtocols(new String[]{protocol});
            SSLEngine serverEngine = serverContext.createSSLEngine();
            serverEngine.setUseClientMode(false);
            serverEngine.setNeedClientAuth(true);
            serverEngine.setEnabledProtocols(new String[]{protocol});
            client = new End(clientEngine);
            server = new End(serverEngine);
        }

        Engines exchange() throws Exception {
            client.engine.beginHandshake();
            server.engine.beginHandshake();
            for (int i = 0; i < 20 && (client.received == 0 || server.received == 0); i++) {
                if (!step(client, server) || !step(server, client)) {
                    break;
                }
            }
            return this;
        }

        // Sends what `from` has to say and lets `to` consume it. False on a failure; each end keeps its first one.
        private static boolean step(End from, End to) {
            byte[] bytes;
            try {
                bytes = from.produce();
            } catch (Exception e) {
                from.failure = from.failure == null ? e : from.failure;
                return false;
            }
            try {
                to.consume(bytes);
                return true;
            } catch (Exception e) {
                to.failure = to.failure == null ? e : to.failure;
                return false;
            }
        }

        // After a failure, delivers what either side still sends, such as an alert, as a network would.
        Engines deliverTheRest() {
            for (int i = 0; i < 2; i++) {
                if (!step(server, client)) {
                    break;
                }
                if (!step(client, server)) {
                    break;
                }
            }
            return this;
        }

        void assertSucceeded() {
            assertNull(client.failure, () -> "client failed: " + client.failure);
            assertNull(server.failure, () -> "server failed: " + server.failure);
            assertEquals(1, client.received);
            assertEquals(1, server.received);
        }
    }

    private static SpiffeId peerOf(SSLSession session) throws Exception {
        Certificate[] chain = session.getPeerCertificates();
        X509Certificate leaf = (X509Certificate) chain[0];
        Collection<List<?>> names = leaf.getSubjectAlternativeNames();
        for (List<?> name : names) {
            if (Integer.valueOf(6).equals(name.get(0))) {
                return SpiffeId.parse((String) name.get(1));
            }
        }
        throw new AssertionError("no URI SAN in " + leaf.getSubjectX500Principal());
    }

    private static void assumeShortSvidTtl() {
        X509Certificate leaf = source.getX509Svid().getLeaf();
        Duration ttl = Duration.ofMillis(leaf.getNotAfter().getTime() - leaf.getNotBefore().getTime());
        assumeTrue(ttl.compareTo(MAX_ROTATION_TTL) <= 0,
                "X.509-SVID TTL " + ttl + " is too long to wait for a rotation; register the entry with a short "
                        + "-x509SVIDTTL");
    }

    // SPIRE rotates an X.509-SVID after half of its lifetime; waits until one more TTL has passed.
    private static X509Svid awaitRotationFrom(BigInteger serial) throws InterruptedException {
        X509Certificate leaf = source.getX509Svid().getLeaf();
        long deadline = leaf.getNotAfter().getTime() + 30_000;
        while (System.currentTimeMillis() < deadline) {
            X509Svid current = source.getX509Svid();
            if (!current.getLeaf().getSerialNumber().equals(serial)) {
                return current;
            }
            Thread.sleep(500);
        }
        throw new AssertionError("SPIRE did not rotate the X.509-SVID with serial " + serial);
    }

    private static void sleepUntil(Instant instant) throws InterruptedException {
        long millis = instant.toEpochMilli() - System.currentTimeMillis();
        if (millis > 0) {
            Thread.sleep(millis);
        }
    }

    // A CA for the trust domain that SPIRE did not create.
    private static X509Certificate unrelatedAuthority() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keys = generator.generateKeyPair();
        X500Name name = new X500Name("CN=Unrelated");
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
                Date.from(now.minusSeconds(3600)), Date.from(now.plusSeconds(3600)), name, keys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
    }

    @Test
    void defaultContextWrapsSocketsAndEngines() throws Exception {
        SSLContext context = new Party().context("TLSv1.3", true);
        assertTrue(context.createSSLEngine() instanceof RevalidatingSslEngine);
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            assertTrue(socket instanceof RevalidatingSslSocket);
        }
    }
}
