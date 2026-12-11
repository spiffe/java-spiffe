package io.spiffe.provider;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.provider.SpiffeSslContextFactory.SslContextOptions;
import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Change;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import io.spiffe.provider.TlsSessionResumptionTest.Role;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.x509svid.X509Svid;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.KeyManagementException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests how the peer is checked after the handshake, which
 * {@link SpiffeSslContextFactory.SslContextOptions.SslContextOptionsBuilder#revalidatePeerOnHandshake(boolean)}
 * controls.
 * <p>
 * The checking side uses default options and the other side opts out. The other side's bundle and verifier
 * counters stay at one when the session is resumed, because only a full handshake calls its trust manager again.
 */
class TlsSessionRevalidationTest {

    private static final int TIMEOUT_MILLIS = 10_000;
    private static final byte REQUEST = 1;
    private static final byte RESPONSE = 2;

    private static final String MATRIX_PREFIX = "{0} {1} {2}";

    private static Authority authority;

    @BeforeAll
    static void createAuthority() throws Exception {
        authority = new Authority();
    }

    // A client and a server of which only one checks its peer again.
    private static final class Pair {
        final Role role;
        final Peer client;
        final Peer server;
        final Peer checker;
        final Peer other;
        final SSLContext clientContext;
        final SSLContext serverContext;

        Pair(String protocol, Role role) throws Exception {
            this.role = role;
            Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
            client = new Peer(authority, authority.issueSvid("client", notAfter));
            server = new Peer(authority, authority.issueSvid("server", notAfter));
            checker = role == Role.SERVER_CHECKS_CLIENT ? server : client;
            other = checker == server ? client : server;
            clientContext = client.newContext(protocol, checker == client);
            serverContext = server.newContext(protocol, checker == server);
        }

        void apply(Change change) {
            if (change == Change.VERIFIER_NARROWED) {
                checker.verifier = SpiffeIdVerifier.acceptId(
                        SpiffeId.fromSegments(TlsSessionResumptionTest.DOMAIN, "other"));
            } else {
                checker.bundle = new X509Bundle(TlsSessionResumptionTest.DOMAIN);
            }
        }

        // The rejection of a resumed session by the checking side alone.
        void assertRejectedOnResumption(Change change, int lookupsBefore, int verificationsBefore) {
            assertEquals(1, other.bundleLookups.get(), "the session was not resumed");
            assertEquals(1, other.verifications.get(), "the session was not resumed");
            assertEquals(lookupsBefore + 1, checker.bundleLookups.get());
            assertEquals(verificationsBefore + (change == Change.VERIFIER_NARROWED ? 1 : 0),
                    checker.verifications.get());
        }
    }

    @ParameterizedTest(name = MATRIX_PREFIX)
    @CsvSource({
            "TLSv1.2, SERVER_CHECKS_CLIENT, VERIFIER_NARROWED",
            "TLSv1.2, SERVER_CHECKS_CLIENT, TRUST_ANCHOR_REMOVED",
            "TLSv1.2, CLIENT_CHECKS_SERVER, VERIFIER_NARROWED",
            "TLSv1.2, CLIENT_CHECKS_SERVER, TRUST_ANCHOR_REMOVED",
            "TLSv1.3, SERVER_CHECKS_CLIENT, VERIFIER_NARROWED",
            "TLSv1.3, SERVER_CHECKS_CLIENT, TRUST_ANCHOR_REMOVED",
            "TLSv1.3, CLIENT_CHECKS_SERVER, VERIFIER_NARROWED",
            "TLSv1.3, CLIENT_CHECKS_SERVER, TRUST_ANCHOR_REMOVED"
    })
    void socket_rejectsResumedSessionBeforeApplicationData(String protocol, Role role, Change change)
            throws Exception {
        Pair pair = new Pair(protocol, role);
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            Exchange first = sockets.exchange(pair.clientContext);
            first.assertSucceeded();
            int lookups = pair.checker.bundleLookups.get();
            int verifications = pair.checker.verifications.get();

            pair.apply(change);
            Exchange resumed = sockets.exchange(pair.clientContext);

            boolean serverChecks = role == Role.SERVER_CHECKS_CLIENT;
            Throwable rejection = serverChecks ? resumed.serverFailure : resumed.clientFailure;
            assertTrue(rejection instanceof SSLHandshakeException, () -> "unexpected outcome: " + rejection);
            assertEquals(0, serverChecks ? resumed.serverRead : resumed.clientRead, "application data was read");
            if (!serverChecks) {
                assertTrue(resumed.serverRead <= 0, "the client sent application data");
            }
            pair.assertRejectedOnResumption(change, lookups, verifications);
        }
    }

    @ParameterizedTest(name = MATRIX_PREFIX)
    @CsvSource({
            "TLSv1.2, SERVER_CHECKS_CLIENT, VERIFIER_NARROWED",
            "TLSv1.2, SERVER_CHECKS_CLIENT, TRUST_ANCHOR_REMOVED",
            "TLSv1.2, CLIENT_CHECKS_SERVER, VERIFIER_NARROWED",
            "TLSv1.2, CLIENT_CHECKS_SERVER, TRUST_ANCHOR_REMOVED",
            "TLSv1.3, SERVER_CHECKS_CLIENT, VERIFIER_NARROWED",
            "TLSv1.3, SERVER_CHECKS_CLIENT, TRUST_ANCHOR_REMOVED",
            "TLSv1.3, CLIENT_CHECKS_SERVER, VERIFIER_NARROWED",
            "TLSv1.3, CLIENT_CHECKS_SERVER, TRUST_ANCHOR_REMOVED"
    })
    void engine_rejectsResumedSessionBeforeApplicationData(String protocol, Role role, Change change)
            throws Exception {
        Pair pair = new Pair(protocol, role);
        Engines first = new Engines(pair.clientContext, pair.serverContext, protocol);
        first.exchange();
        first.assertSucceeded();
        int lookups = pair.checker.bundleLookups.get();
        int verifications = pair.checker.verifications.get();

        pair.apply(change);
        Engines resumed = new Engines(pair.clientContext, pair.serverContext, protocol);
        resumed.exchange();

        Side checking = role == Role.SERVER_CHECKS_CLIENT ? resumed.server : resumed.client;
        assertTrue(checking.failure instanceof SSLHandshakeException, () -> "unexpected outcome: " + checking.failure);
        assertEquals(0, checking.received, "application data was delivered");
        assertArrayEquals(new byte[checking.application.capacity()], checking.application.array(),
                "rejected data was left in the buffer");
        if (checking == resumed.client) {
            assertEquals(0, resumed.server.received, "the client sent application data");
        }
        pair.assertRejectedOnResumption(change, lookups, verifications);

        // The rejection is permanent for the engine, and it sends no application data afterwards.
        assertThrows(SSLHandshakeException.class,
                () -> checking.engine.unwrap(ByteBuffer.allocate(0), ByteBuffer.allocate(16)));
        SSLEngineResult result = checking.engine.wrap(ByteBuffer.wrap(new byte[]{REQUEST}),
                ByteBuffer.allocate(checking.engine.getSession().getPacketBufferSize()));
        assertEquals(0, result.bytesConsumed());

        // The final session does not present the rejected peer, and still gives usable buffer sizes.
        SSLSession finalSession = checking.engine.getSession();
        assertThrows(SSLPeerUnverifiedException.class, finalSession::getPeerCertificates);
        assertThrows(SSLPeerUnverifiedException.class, finalSession::getPeerPrincipal);
        assertTrue(finalSession.getPacketBufferSize() > 0);
        assertTrue(finalSession.getApplicationBufferSize() > 0);
        assertNull(checking.engine.getHandshakeSession());
    }

    // An engine checks a session before its first application data, not only on FINISHED, because a SunJSSE TLS 1.3
    // server unwraps the client's first data before it reports FINISHED. This shows that the engine tests above
    // exercise that path.
    @Test
    void engineHarness_tls13ServerReceivesApplicationDataBeforeItReportsFinished() throws Exception {
        Pair pair = new Pair("TLSv1.3", Role.SERVER_CHECKS_CLIENT);
        Engines first = new Engines(pair.clientContext, pair.serverContext, "TLSv1.3").exchange();
        first.assertSucceeded();
        assertTrue(first.server.receivedBeforeFinished, "the server reported FINISHED before the client's data");

        Engines resumed = new Engines(pair.clientContext, pair.serverContext, "TLSv1.3").exchange();
        resumed.assertSucceeded();
        assertTrue(resumed.server.receivedBeforeFinished, "the server reported FINISHED before the client's data");
    }

    @ParameterizedTest
    @CsvSource({
            "TLSv1.2, SERVER_CHECKS_CLIENT", "TLSv1.2, CLIENT_CHECKS_SERVER",
            "TLSv1.3, SERVER_CHECKS_CLIENT", "TLSv1.3, CLIENT_CHECKS_SERVER"
    })
    void engine_rejectsWhenTheResumedHandshakeCompletes_beforeAnyApplicationData(String protocol, Role role)
            throws Exception {
        Pair pair = new Pair(protocol, role);
        new Engines(pair.clientContext, pair.serverContext, protocol).exchange().assertSucceeded();
        int lookups = pair.checker.bundleLookups.get();
        int verifications = pair.checker.verifications.get();
        pair.apply(Change.VERIFIER_NARROWED);

        Engines resumed = new Engines(pair.clientContext, pair.serverContext, protocol);
        resumed.client.sent = true;
        resumed.server.sent = true;
        resumed.exchange();

        Side checking = role == Role.SERVER_CHECKS_CLIENT ? resumed.server : resumed.client;
        assertTrue(checking.failure instanceof SSLHandshakeException, () -> "unexpected outcome: " + checking.failure);
        pair.assertRejectedOnResumption(Change.VERIFIER_NARROWED, lookups, verifications);
    }

    @ParameterizedTest
    @CsvSource({
            "TLSv1.2, SERVER_CHECKS_CLIENT", "TLSv1.2, CLIENT_CHECKS_SERVER",
            "TLSv1.3, SERVER_CHECKS_CLIENT", "TLSv1.3, CLIENT_CHECKS_SERVER"
    })
    void unchangedPolicy_sessionIsStillResumedAndPeerIsValidatedAgain(String protocol, Role role) throws Exception {
        Pair pair = new Pair(protocol, role);
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            Exchange first = sockets.exchange(pair.clientContext);
            first.assertSucceeded();
            int lookups = pair.checker.bundleLookups.get();

            Exchange resumed = sockets.exchange(pair.clientContext);

            resumed.assertSucceeded();
            assertEquals(first.clientSession.getCreationTime(), resumed.clientSession.getCreationTime());
            assertEquals(1, pair.other.bundleLookups.get());
            assertEquals(lookups + 1, pair.checker.bundleLookups.get());
        }

        Pair engines = new Pair(protocol, role);
        new Engines(engines.clientContext, engines.serverContext, protocol).exchange().assertSucceeded();
        int lookups = engines.checker.bundleLookups.get();
        new Engines(engines.clientContext, engines.serverContext, protocol).exchange().assertSucceeded();
        assertEquals(1, engines.other.bundleLookups.get(), "the session was not resumed");
        assertTrue(engines.checker.bundleLookups.get() > lookups);
    }

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void uncheckedExceptionFromVerifierRejectsResumedSession(String protocol) throws Exception {
        Pair pair = new Pair(protocol, Role.SERVER_CHECKS_CLIENT);
        new Engines(pair.clientContext, pair.serverContext, protocol).exchange().assertSucceeded();
        IllegalStateException cause = new IllegalStateException("policy unavailable");
        pair.checker.verifier = (id, chain) -> {
            throw cause;
        };

        Engines resumed = new Engines(pair.clientContext, pair.serverContext, protocol).exchange();

        assertTrue(resumed.server.failure instanceof SSLHandshakeException);
        assertSame(cause, resumed.server.failure.getCause());
        assertEquals(0, resumed.server.received);
        assertEquals(1, pair.other.bundleLookups.get(), "the session was not resumed");
    }

    // A TLS 1.3 KeyUpdate makes the engine report FINISHED, but the session and its peer do not change.
    @ParameterizedTest
    @CsvSource({
            "SERVER_CHECKS_CLIENT, true", "SERVER_CHECKS_CLIENT, false",
            "CLIENT_CHECKS_SERVER, true", "CLIENT_CHECKS_SERVER, false"
    })
    void engine_keyUpdate_doesNotCheckTheUnchangedSessionAgain(Role role, boolean fromPeer) throws Exception {
        String protocol = "TLSv1.3";
        Pair pair = new Pair(protocol, role);
        Engines engines = new Engines(pair.clientContext, pair.serverContext, protocol).exchange();
        engines.assertSucceeded();
        Side checking = role == Role.SERVER_CHECKS_CLIENT ? engines.server : engines.client;
        Side other = checking == engines.server ? engines.client : engines.server;
        int lookups = pair.checker.bundleLookups.get();
        // The established peer would now be rejected, as after its SVID expired.
        pair.apply(Change.VERIFIER_NARROWED);

        (fromPeer ? other : checking).engine.beginHandshake();
        Side first = fromPeer ? other : checking;
        Side second = first == other ? checking : other;
        first.sent = false;
        second.sent = false;
        for (int i = 0; i < 3; i++) {
            if (!Engines.step(first, () -> first.send(true)) || !Engines.step(second, () -> second.receive(first))
                    || !Engines.step(second, () -> second.send(true))
                    || !Engines.step(first, () -> first.receive(second))) {
                break;
            }
        }

        assertNull(checking.failure, () -> "the connection was closed: " + checking.failure);
        assertNull(other.failure, () -> "the connection was closed: " + other.failure);
        assertEquals(2, checking.received, "application data after the KeyUpdate was not delivered");
        assertEquals(2, other.received, "application data after the KeyUpdate was not delivered");
        assertEquals(lookups, pair.checker.bundleLookups.get(), "the unchanged session was checked again");
    }

    // A client engine whose session carries an outdated SVID searches its session cache when the handshake
    // finishes, and for each session ticket until application data arrives. A later KeyUpdate also reports FINISHED,
    // and does not search the cache again.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void engine_staleClientSession_searchesTheSessionCacheOnlyUntilApplicationDataArrives(boolean fromPeer)
            throws Exception {
        String protocol = "TLSv1.3";
        Pair pair = new Pair(protocol, Role.CLIENT_CHECKS_SERVER);
        SSLContext providerContext = pair.client.newContext(protocol, false);
        SSLSessionContext cache = providerContext.getClientSessionContext();
        AtomicInteger searches = new AtomicInteger();
        SSLSessionContext countingCache = mock(SSLSessionContext.class);
        when(countingCache.getIds()).thenAnswer(invocation -> {
            searches.incrementAndGet();
            return cache.getIds();
        });
        when(countingCache.getSession(any())).thenAnswer(invocation -> cache.getSession(invocation.getArgument(0)));
        X509Certificate rotatedLeaf = authority.issueSvid("client", Instant.now().plus(1, ChronoUnit.HOURS)).getLeaf();
        X509TrustManager acceptAll = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        SSLEngine clientEngine = new RevalidatingSslEngine(providerContext.createSSLEngine("localhost", 443),
                new PeerRevalidator(acceptAll, () -> rotatedLeaf, countingCache));
        Engines engines = new Engines(clientEngine, pair.serverContext.createSSLEngine(), protocol).exchange();
        engines.assertSucceeded();
        // The handshake, and the session ticket that arrived with the server's application data.
        assertEquals(2, searches.get());

        Side client = engines.client;
        Side server = engines.server;
        Side first = fromPeer ? server : client;
        Side second = first == server ? client : server;
        first.engine.beginHandshake();
        first.sent = false;
        second.sent = false;
        for (int i = 0; i < 3; i++) {
            if (!Engines.step(first, () -> first.send(true)) || !Engines.step(second, () -> second.receive(first))
                    || !Engines.step(second, () -> second.send(true))
                    || !Engines.step(first, () -> first.receive(second))) {
                break;
            }
        }

        assertNull(client.failure, () -> "the connection was closed: " + client.failure);
        assertEquals(2, client.received, "application data after the KeyUpdate was not delivered");
        assertTrue(client.finished);
        assertEquals(2, searches.get(), "the KeyUpdate searched the session cache again");
    }

    // A TLS 1.2 renegotiation that resumes the current session keeps the session object and its peer, like a TLS 1.3
    // KeyUpdate: it is not checked again, and the data the server sends after its Finished is delivered.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void engine_renegotiationThatResumesTheCurrentSession_isNotCheckedAgain(boolean policyNarrowed) throws Exception {
        String protocol = "TLSv1.2";
        Pair pair = new Pair(protocol, Role.CLIENT_CHECKS_SERVER);
        Engines engines = new Engines(pair.clientContext, pair.serverContext, protocol).exchange();
        engines.assertSucceeded();
        Side client = engines.client;
        Side server = engines.server;
        int verifications = pair.other.verifications.get();
        int lookups = pair.checker.bundleLookups.get();
        SSLSession established = client.engine.getSession();
        if (policyNarrowed) {
            pair.apply(Change.VERIFIER_NARROWED);
        }

        client.engine.beginHandshake();
        client.send(false);                       // ClientHello
        server.receive(client);
        server.send(false);                       // ServerHello, ChangeCipherSpec, Finished
        assertEquals(HandshakeStatus.NEED_UNWRAP, server.engine.getHandshakeStatus());
        SSLEngineResult data = server.engine.wrap(ByteBuffer.wrap(new byte[]{RESPONSE}), server.network);
        assertEquals(1, data.bytesConsumed(), "SunJSSE did not send data during the renegotiation");
        boolean completed = Engines.step(client, () -> client.receive(server))
                && Engines.step(client, () -> client.send(false))       // ChangeCipherSpec, Finished
                && Engines.step(server, () -> server.receive(client));

        assertTrue(completed, () -> "the connection was closed: " + client.failure);
        assertEquals(verifications, pair.other.verifications.get(), "the renegotiation was not abbreviated");
        assertSame(established, client.engine.getSession(), "the renegotiation did not resume the current session");
        assertEquals(lookups, pair.checker.bundleLookups.get(), "the unchanged session was checked again");
        assertEquals(2, client.received);
        assertEquals(RESPONSE, client.application.get(1));
    }

    // The server cannot make a client with stateless session tickets drop a session it rejects. A client from
    // these contexts drops a resumed session that carries a local SVID other than its current one. The connection that
    // resumes it still presents the old SVID; the one after presents the rotated SVID in a full handshake.
    private static final class Rotation {
        final String protocol;
        final boolean sockets;
        final Peer client;
        final Peer server;
        final SSLContext clientContext;
        final SSLContext serverContext;
        final Sockets listener;
        Engines lastEngines;

        Rotation(String protocol, String transport, Instant clientNotAfter) throws Exception {
            this(protocol, transport, clientNotAfter, true);
        }

        Rotation(String protocol, String transport, Instant clientNotAfter, boolean clientRevalidates)
                throws Exception {
            this.protocol = protocol;
            this.sockets = transport.equals("socket");
            client = new Peer(authority, authority.issueSvid("client", clientNotAfter));
            server = newPeer("server");
            clientContext = client.newContext(protocol, clientRevalidates);
            serverContext = server.newContext(protocol);
            listener = sockets ? new Sockets(serverContext, protocol, true) : null;
        }

        void rotate() throws Exception {
            client.svid = authority.issueSvid("client", Instant.now().plus(1, ChronoUnit.HOURS));
        }

        // Connects once. Returns the client certificate the server saw, or null if the connection failed.
        X509Certificate connect() throws Exception {
            if (sockets) {
                Exchange exchange = listener.exchange(clientContext);
                return exchange.serverFailure == null && exchange.clientFailure == null ? exchange.serverPeer : null;
            }
            Engines engines = new Engines(clientContext, serverContext, protocol).exchange();
            lastEngines = engines;
            // Deliver what the server still sends after a rejection, as a real transport would: closure messages,
            // and with TLS 1.3 on SunJSSE a session ticket.
            try {
                engines.server.send(false);
            } catch (SSLException | IllegalStateException closed) {
                // The wrap that closes the outbound side still wrote its records.
            }
            Engines.step(engines.client, () -> engines.client.receive(engines.server));
            return engines.server.failure == null && engines.client.failure == null && engines.server.received == 1
                    ? peerOf(engines.server.engine.getSession())
                    : null;
        }

        int serverLookups() {
            return server.bundleLookups.get();
        }

        void close() throws IOException {
            if (listener != null) {
                listener.close();
            }
        }
    }

    @ParameterizedTest
    @CsvSource({"TLSv1.2, socket", "TLSv1.2, engine", "TLSv1.3, socket", "TLSv1.3, engine"})
    void clientWhoseSvidRotated_dropsTheResumedSession_beforeTheOldSvidExpires(String protocol, String transport)
            throws Exception {
        Rotation rotation = new Rotation(protocol, transport, Instant.now().plus(1, ChronoUnit.HOURS));
        try {
            X509Certificate old = rotation.client.svid.getLeaf();
            assertEquals(old, rotation.connect());
            rotation.rotate();

            int lookups = rotation.serverLookups();
            assertEquals(old, rotation.connect(), "the old SVID is still valid, so the resumed session is accepted");
            assertEquals(1, rotation.serverLookups() - lookups, "the session was not resumed");

            lookups = rotation.serverLookups();
            assertEquals(rotation.client.svid.getLeaf(), rotation.connect(), "the client resumed its old session");
            assertEquals(2, rotation.serverLookups() - lookups, "the session was resumed");
        } finally {
            rotation.close();
        }
    }

    // Dropping an outdated session also removes the client cache entry for its server, which can hold a session
    // negotiated with the current SVID. Here a connection that resumed with the old SVID receives its session ticket
    // only after another connection cached a session with the new SVID. The next connection then makes one more full
    // handshake, and the one after resumes.
    @Test
    void engine_lateTicketOfAnOutdatedSession_costsOneMoreFullHandshake() throws Exception {
        String protocol = "TLSv1.3";
        Rotation rotation = new Rotation(protocol, "engine", Instant.now().plus(1, ChronoUnit.HOURS));
        X509Certificate old = rotation.client.svid.getLeaf();
        assertEquals(old, rotation.connect());
        rotation.rotate();
        X509Certificate current = rotation.client.svid.getLeaf();

        // Resumes with the old SVID. The server's ticket and response are held back.
        int lookups = rotation.serverLookups();
        Engines held = new Engines(rotation.clientContext, rotation.serverContext, protocol);
        Side client = held.client;
        Side server = held.server;
        client.engine.beginHandshake();
        server.engine.beginHandshake();
        for (int i = 0; i < 10 && server.received == 0; i++) {
            client.send(true);
            server.receive(client);
            if (server.received == 0) {
                server.send(false);
                client.receive(server);
            }
        }
        server.send(true);
        assertTrue(client.finished);
        assertEquals(1, server.received);
        assertEquals(old, peerOf(server.engine.getSession()));
        assertEquals(1, rotation.serverLookups() - lookups, "the session was not resumed");

        lookups = rotation.serverLookups();
        assertEquals(current, rotation.connect());
        assertEquals(2, rotation.serverLookups() - lookups, "the session was resumed");

        client.receive(server);
        assertNull(client.failure);
        assertEquals(1, client.received);

        lookups = rotation.serverLookups();
        assertEquals(current, rotation.connect());
        assertEquals(2, rotation.serverLookups() - lookups, "the current session was not dropped");

        lookups = rotation.serverLookups();
        assertEquals(current, rotation.connect());
        assertEquals(1, rotation.serverLookups() - lookups, "the current session was not resumed");
    }

    // The client's SVID can also rotate while a handshake is in progress, after the client presented the old one.
    // The client then drops the session it has just negotiated, since it carries an SVID other than the current one,
    // and its next connection is a full handshake with the new SVID instead of a resumption. Here the server's
    // verifier rotates the client's SVID: with TLS 1.2 it runs after the client sent its certificate and before the
    // client's handshake ends.
    @ParameterizedTest
    @ValueSource(strings = {"socket", "engine"})
    void clientWhoseSvidRotatesDuringItsHandshake_dropsThatSession_andDoesNotResumeIt(String transport)
            throws Exception {
        Rotation rotation = new Rotation("TLSv1.2", transport, Instant.now().plus(1, ChronoUnit.HOURS));
        try {
            X509Certificate old = rotation.client.svid.getLeaf();
            X509Svid next = authority.issueSvid("client", Instant.now().plus(1, ChronoUnit.HOURS));
            AtomicInteger serverChecks = new AtomicInteger();
            rotation.server.verifier = (id, chain) -> {
                if (serverChecks.getAndIncrement() == 0) {
                    rotation.client.svid = next;
                }
            };
            assertEquals(old, rotation.connect());

            int lookups = rotation.serverLookups();
            assertEquals(next.getLeaf(), rotation.connect(), "the client resumed the session of its old SVID");
            assertEquals(2, rotation.serverLookups() - lookups, "the session was resumed");

            lookups = rotation.serverLookups();
            assertEquals(next.getLeaf(), rotation.connect());
            assertEquals(1, rotation.serverLookups() - lookups, "the session of the new SVID was not resumed");
        } finally {
            rotation.close();
        }
    }

    @ParameterizedTest
    @CsvSource({"TLSv1.2, socket", "TLSv1.2, engine", "TLSv1.3, socket", "TLSv1.3, engine"})
    void clientWhoseSvidExpired_recoversAfterOneRejectedResumption(String protocol, String transport)
            throws Exception {
        Instant expiry = Instant.now().plusSeconds(3);
        Rotation rotation = new Rotation(protocol, transport, expiry);
        try {
            assertNotNull(rotation.connect());
            awaitExpiry(expiry);
            rotation.rotate();

            int lookups = rotation.serverLookups();
            assertNull(rotation.connect(), "the server accepted an expired client certificate");
            assertEquals(1, rotation.serverLookups() - lookups, "the session was not resumed");

            assertEquals(rotation.client.svid.getLeaf(), rotation.connect(),
                    "the client is still locked out with its expired session");
        } finally {
            rotation.close();
        }
    }

    private static void awaitExpiry(Instant expiry) throws InterruptedException {
        while (!Instant.now().isAfter(expiry.plusMillis(500))) {
            Thread.sleep(100);
        }
    }

    // On engines, a server engine that rejects a resumed session sends a fatal alert. SunJSSE clients drop a session
    // on a fatal alert, but not on a close_notify, so this also lets a client that does not drop it on its own, such
    // as one that opted out, present its new SVID in a full handshake on the next connection.
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void serverEngineRejection_sendsAFatalAlert_soThatAnyClientDropsTheSession(String protocol) throws Exception {
        Instant expiry = Instant.now().plusSeconds(3);
        Rotation rotation = new Rotation(protocol, "engine", expiry, false);
        assertNotNull(rotation.connect());
        awaitExpiry(expiry);
        rotation.rotate();

        int lookups = rotation.serverLookups();
        assertNull(rotation.connect(), "the server accepted an expired client certificate");
        assertEquals(1, rotation.serverLookups() - lookups, "the session was not resumed");
        Throwable alert = rotation.lastEngines.client.failure;
        assertNotNull(alert, "the client received no fatal alert");
        assertTrue(alert.getMessage().contains("fatal alert"), alert::toString);

        assertEquals(rotation.client.svid.getLeaf(), rotation.connect(),
                "the client is still locked out with its expired session");
    }

    // An Error from a verifier is a failure to complete the check, so it is a rejection like any other.
    private static final class PolicyError extends Error {
        PolicyError() {
            super("policy failed");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void engine_errorFromVerifierRejectsResumedSession_permanently(String protocol) throws Exception {
        Pair pair = new Pair(protocol, Role.SERVER_CHECKS_CLIENT);
        new Engines(pair.clientContext, pair.serverContext, protocol).exchange().assertSucceeded();
        pair.checker.verifier = (id, chain) -> {
            throw new PolicyError();
        };

        Engines resumed = new Engines(pair.clientContext, pair.serverContext, protocol).exchange();

        Side server = resumed.server;
        assertTrue(server.failure instanceof SSLHandshakeException, () -> "unexpected outcome: " + server.failure);
        assertTrue(server.failure.getCause() instanceof PolicyError, () -> "cause: " + server.failure.getCause());
        assertEquals(0, server.received);
        assertEquals(1, pair.other.bundleLookups.get(), "the session was not resumed");
        assertThrows(SSLHandshakeException.class,
                () -> server.engine.unwrap(ByteBuffer.allocate(0), ByteBuffer.allocate(16)));
        SSLEngineResult result = server.engine.wrap(ByteBuffer.wrap(new byte[]{RESPONSE}),
                ByteBuffer.allocate(server.engine.getSession().getPacketBufferSize()));
        assertEquals(0, result.bytesConsumed());
        assertThrows(SSLPeerUnverifiedException.class, server.engine.getSession()::getPeerCertificates);
    }

    @ParameterizedTest
    @CsvSource({
            "TLSv1.2, SERVER_CHECKS_CLIENT", "TLSv1.2, CLIENT_CHECKS_SERVER",
            "TLSv1.3, SERVER_CHECKS_CLIENT", "TLSv1.3, CLIENT_CHECKS_SERVER"
    })
    void socket_errorFromVerifierRejectsResumedSession(String protocol, Role role) throws Exception {
        Pair pair = new Pair(protocol, role);
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            sockets.exchange(pair.clientContext).assertSucceeded();
            pair.checker.verifier = (id, chain) -> {
                throw new PolicyError();
            };

            Exchange resumed = sockets.exchange(pair.clientContext);

            boolean serverChecks = role == Role.SERVER_CHECKS_CLIENT;
            Throwable rejection = serverChecks ? resumed.serverFailure : resumed.clientFailure;
            assertTrue(rejection instanceof SSLHandshakeException, () -> "unexpected outcome: " + rejection);
            assertTrue(rejection.getCause() instanceof PolicyError, () -> "cause: " + rejection.getCause());
            assertEquals(0, serverChecks ? resumed.serverRead : resumed.clientRead, "application data was read");
            assertEquals(1, pair.other.bundleLookups.get(), "the session was not resumed");
        }
    }

    // The check that an explicit handshake runs on an established connection, here a TLS 1.2 renegotiation.
    @Test
    void socket_errorFromVerifierOnExplicitHandshake_closesTheConnection() throws Exception {
        String protocol = "TLSv1.2";
        Pair pair = new Pair(protocol, Role.CLIENT_CHECKS_SERVER);
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            Future<?> server = sockets.acceptAndEchoTwice();
            try (SSLSocket socket = sockets.connect(pair.clientContext)) {
                socket.getOutputStream().write(REQUEST);
                assertEquals(RESPONSE, socket.getInputStream().read());
                pair.checker.verifier = (id, chain) -> {
                    throw new PolicyError();
                };

                SSLHandshakeException rejection = assertThrows(SSLHandshakeException.class, socket::startHandshake);

                assertTrue(rejection.getCause() instanceof PolicyError, () -> "cause: " + rejection.getCause());
                assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(REQUEST));
                assertThrows(SSLHandshakeException.class, () -> socket.getInputStream().read());
                assertTrue(socket.isClosed());
            }
            server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void serverWithoutClientAuthentication_acceptsAnonymousClients(String protocol) throws Exception {
        Pair pair = new Pair(protocol, Role.SERVER_CHECKS_CLIENT);
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, false)) {
            sockets.exchange(pair.clientContext).assertSucceeded();
            sockets.exchange(pair.clientContext).assertSucceeded();
        }
        assertEquals(0, pair.server.verifications.get());
    }

    // Each operation gets its own resumed session: a rejection invalidates the session.
    @ParameterizedTest
    @CsvSource({
            "TLSv1.2, READ", "TLSv1.2, READ_ARRAY", "TLSv1.2, SKIP", "TLSv1.2, WRITE", "TLSv1.2, WRITE_ARRAY",
            "TLSv1.2, START_HANDSHAKE",
            "TLSv1.3, READ", "TLSv1.3, READ_ARRAY", "TLSv1.3, SKIP", "TLSv1.3, WRITE", "TLSv1.3, WRITE_ARRAY",
            "TLSv1.3, START_HANDSHAKE"
    })
    void socket_everyOperationThatStartsTheHandshakeValidatesThePeer(String protocol, SocketOperation operation)
            throws Exception {
        Pair pair = new Pair(protocol, Role.CLIENT_CHECKS_SERVER);
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            sockets.exchange(pair.clientContext).assertSucceeded();
            int lookups = pair.checker.bundleLookups.get();
            int verifications = pair.checker.verifications.get();
            pair.apply(Change.VERIFIER_NARROWED);

            Exchange exchange = new Exchange();
            Future<?> server = sockets.acceptAndEcho(exchange);
            try (SSLSocket socket = sockets.connect(pair.clientContext)) {
                assertThrows(SSLHandshakeException.class, () -> operation.run(socket));
            }
            server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);

            assertTrue(exchange.serverRead <= 0, "the client sent application data");
            pair.assertRejectedOnResumption(Change.VERIFIER_NARROWED, lookups, verifications);
        }
    }

    private enum SocketOperation {
        READ, READ_ARRAY, SKIP, WRITE, WRITE_ARRAY, START_HANDSHAKE;

        void run(SSLSocket socket) throws IOException {
            switch (this) {
                case READ:
                    socket.getInputStream().read();
                    break;
                case READ_ARRAY:
                    socket.getInputStream().read(new byte[1]);
                    break;
                case SKIP:
                    socket.getInputStream().skip(1);
                    break;
                case WRITE:
                    socket.getOutputStream().write(REQUEST);
                    break;
                case WRITE_ARRAY:
                    socket.getOutputStream().write(new byte[]{REQUEST});
                    break;
                default:
                    socket.startHandshake();
            }
        }
    }

    @Test
    void socket_sessionOfRejectedPeerCarriesNoPeerIdentity() throws Exception {
        Pair pair = new Pair("TLSv1.3", Role.CLIENT_CHECKS_SERVER);
        try (Sockets sockets = new Sockets(pair.serverContext, "TLSv1.3", true)) {
            sockets.exchange(pair.clientContext).assertSucceeded();
            pair.apply(Change.VERIFIER_NARROWED);

            Future<?> server = sockets.acceptAndEcho(new Exchange());
            try (SSLSocket socket = sockets.connect(pair.clientContext)) {
                SSLSession session = socket.getSession();

                assertThrows(SSLPeerUnverifiedException.class, session::getPeerCertificates);
                assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(REQUEST));
                assertTrue(socket.isClosed());
            }
            server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        }
    }

    @Test
    void socket_handshakeListenerReceivesTheValidatingSocket() throws Exception {
        Pair pair = new Pair("TLSv1.3", Role.CLIENT_CHECKS_SERVER);
        try (Sockets sockets = new Sockets(pair.serverContext, "TLSv1.3", true)) {
            LinkedBlockingQueue<HandshakeCompletedEvent> events = new LinkedBlockingQueue<>();
            HandshakeCompletedListener listener = events::add;
            Future<?> server = sockets.acceptAndEcho(new Exchange());
            try (SSLSocket socket = sockets.connect(pair.clientContext)) {
                socket.addHandshakeCompletedListener(listener);
                socket.getOutputStream().write(REQUEST);
                assertEquals(RESPONSE, socket.getInputStream().read());

                HandshakeCompletedEvent event = events.poll(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
                assertNotNull(event);
                assertSame(socket, event.getSocket());
                socket.removeHandshakeCompletedListener(listener);
                assertThrows(IllegalArgumentException.class, () -> socket.removeHandshakeCompletedListener(listener));
            }
            server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        }
    }

    @Test
    void revalidationIsOnByDefault_forTheBuilderAndThePublicConstructors() throws Exception {
        Peer peer = newPeer("client");

        assertTrue(peer.options("TLSv1.3").build().isRevalidatePeerOnHandshake());
        assertTrue(peer.options("TLSv1.3").revalidatePeerOnHandshake(true).build().isRevalidatePeerOnHandshake());
        assertFalse(peer.options("TLSv1.3").revalidatePeerOnHandshake(false).build().isRevalidatePeerOnHandshake());
        assertTrue(new SslContextOptions("TLSv1.3", peer, null, true).isRevalidatePeerOnHandshake());
        assertTrue(new SslContextOptions("TLSv1.3", peer, null, false, SpiffeIdVerifier.acceptAny())
                .isRevalidatePeerOnHandshake());
        assertTrue(SpiffeSslContextFactory.getSslContext(new SslContextOptions("TLSv1.3", peer, null, true))
                .createSSLEngine() instanceof RevalidatingSslEngine);
    }

    @Test
    void defaultContextCoversEveryFactoryAndCannotBeInitializedAgain() throws Exception {
        SslContextOptions options = newPeer("client").options("TLSv1.3").build();
        SSLContext context = SpiffeSslContextFactory.getSslContext(options);

        assertThrows(KeyManagementException.class, () -> context.init(null, null, null));
        assertTrue(context.createSSLEngine() instanceof RevalidatingSslEngine);
        assertTrue(context.createSSLEngine("localhost", 443) instanceof RevalidatingSslEngine);
        assertEquals("localhost", context.createSSLEngine("localhost", 443).getPeerHost());
        try (Socket socket = context.getSocketFactory().createSocket();
             Socket fromSpiffeFactory = new SpiffeSslSocketFactory(options).createSocket();
             ServerSocket serverSocket = context.getServerSocketFactory().createServerSocket(0)) {
            assertTrue(socket instanceof RevalidatingSslSocket);
            assertTrue(fromSpiffeFactory instanceof RevalidatingSslSocket);
            assertTrue(serverSocket instanceof RevalidatingSslServerSocket);
        }
        assertNull(context.getDefaultSSLParameters().getServerNames());
    }

    @Test
    void optOutReturnsTheProviderTypes() throws Exception {
        SslContextOptions options = newPeer("client").options("TLSv1.3").revalidatePeerOnHandshake(false).build();
        SSLContext context = SpiffeSslContextFactory.getSslContext(options);

        assertFalse(context.createSSLEngine() instanceof RevalidatingSslEngine);
        try (Socket socket = context.getSocketFactory().createSocket();
             Socket fromSpiffeFactory = new SpiffeSslSocketFactory(options).createSocket();
             ServerSocket serverSocket = context.getServerSocketFactory().createServerSocket(0)) {
            assertFalse(socket instanceof RevalidatingSslSocket);
            assertFalse(fromSpiffeFactory instanceof RevalidatingSslSocket);
            assertFalse(serverSocket instanceof RevalidatingSslServerSocket);
        }
        context.init(null, null, null);
    }

    // On a socket, a second explicit startHandshake() repeats the check. The handshake that it starts on TLS 1.2
    // completes later, inside a read or a write. The client resumes the session that it already checked, and the
    // check is not repeated for it.
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void socket_secondStartHandshakeChecksAgain_butARenegotiationThatKeepsTheSessionDoesNot(String protocol)
            throws Exception {
        Pair pair = new Pair(protocol, Role.CLIENT_CHECKS_SERVER);
        LinkedBlockingQueue<HandshakeCompletedEvent> handshakes = new LinkedBlockingQueue<>();
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            Future<?> server = sockets.acceptAndEchoTwice();
            try (SSLSocket socket = sockets.connect(pair.clientContext)) {
                socket.addHandshakeCompletedListener(handshakes::add);
                echo(socket);
                assertNotNull(handshakes.poll(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS));
                // The trust manager during the handshake, and the check after it.
                assertEquals(2, pair.client.verifications.get());

                socket.startHandshake();
                assertEquals(3, pair.client.verifications.get());

                echo(socket);
                if (protocol.equals("TLSv1.2")) {
                    assertNotNull(handshakes.poll(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
                            "the second handshake did not complete");
                }
                assertEquals(3, pair.client.verifications.get());
            }
            server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void socket_secondStartHandshakeRejectsAPeerThatIsNoLongerAccepted(String protocol) throws Exception {
        Pair pair = new Pair(protocol, Role.CLIENT_CHECKS_SERVER);
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            Future<?> server = sockets.acceptAndEchoTwice();
            try (SSLSocket socket = sockets.connect(pair.clientContext)) {
                echo(socket);
                pair.apply(Change.VERIFIER_NARROWED);

                assertThrows(SSLHandshakeException.class, socket::startHandshake);
                assertTrue(socket.isClosed());
            }
            server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        }
    }

    // A read in progress while a server checks its peer again can complete the TLS 1.2 renegotiation that the recheck
    // started, and a renegotiation that resumes a session does not call the trust manager. The read returns data only
    // once the session that the renegotiation installed has passed the check. Here the client resumes the session of
    // another connection: it drops its first session before that connection, which would otherwise resume it, as it
    // does on JDK 8 and 11. The policy narrows after the recheck's check, which passes; the verifier then holds the
    // next check open until the read returns, or for 2 seconds.
    @Test
    void socket_readDuringARecheck_returnsNoDataFromASessionThatWasNotChecked() throws Exception {
        String protocol = "TLSv1.2";
        Pair pair = new Pair(protocol, Role.SERVER_CHECKS_CLIENT);
        CountDownLatch clientWrote = new CountDownLatch(1);
        CountDownLatch readReturned = new CountDownLatch(1);
        ExecutorService threads = Executors.newCachedThreadPool();
        try (Sockets sockets = new Sockets(pair.serverContext, protocol, true)) {
            Future<SSLSocket> accepted = threads.submit(() -> (SSLSocket) sockets.listener.accept());
            try (SSLSocket client = sockets.connect(pair.clientContext);
                 SSLSocket server = accepted.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)) {
                server.setSoTimeout(TIMEOUT_MILLIS);
                Future<Integer> first = threads.submit(() -> server.getInputStream().read());
                client.getOutputStream().write(REQUEST);
                assertEquals(REQUEST, first.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS));
                // The client caches the session of a second connection for the same server, a new session.
                byte[] firstSession = client.getSession().getId();
                client.getSession().invalidate();
                sockets.exchange(pair.clientContext).assertSucceeded();
                LinkedBlockingQueue<HandshakeCompletedEvent> renegotiations = new LinkedBlockingQueue<>();
                client.addHandshakeCompletedListener(renegotiations::add);

                Future<Integer> read = threads.submit(() -> {
                    try {
                        return server.getInputStream().read();
                    } finally {
                        readReturned.countDown();
                    }
                });
                // Let the read enter the provider before the check starts.
                Thread.sleep(200);
                int verificationsBefore = pair.server.verifications.get();
                SpiffeIdVerifier narrowed = SpiffeIdVerifier.acceptId(
                        SpiffeId.fromSegments(TlsSessionResumptionTest.DOMAIN, "other"));
                AtomicBoolean firstCheck = new AtomicBoolean(true);
                pair.server.verifier = (id, chain) -> {
                    if (firstCheck.getAndSet(false)) {
                        return;
                    }
                    awaitQuietly(clientWrote, TIMEOUT_MILLIS);
                    awaitQuietly(readReturned, 2_000);
                    narrowed.verify(id, chain);
                };
                Future<?> recheck = threads.submit(() -> {
                    server.startHandshake();
                    return null;
                });
                // The client answers the HelloRequest inside a read, then writes on the resumed session.
                threads.submit(() -> client.getInputStream().read());
                HandshakeCompletedEvent renegotiation = renegotiations.poll(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
                assertNotNull(renegotiation, "the client did not renegotiate");
                assertFalse(Arrays.equals(firstSession, renegotiation.getSession().getId()),
                        "the renegotiation resumed the connection's own session, not that of another connection");
                client.getOutputStream().write(REQUEST);
                clientWrote.countDown();

                ExecutionException readFailure = assertThrows(ExecutionException.class,
                        () -> read.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
                        "the read returned data of a session that was not checked");
                assertTrue(readFailure.getCause() instanceof IOException, readFailure.getCause().toString());
                // The recheck's own check passed. The renegotiation it requested completes later, inside the read,
                // which checks the session and rejects the peer. Only if the renegotiation had completed before the
                // provider returned would the recheck have checked it, and rejected the peer itself.
                try {
                    recheck.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
                } catch (ExecutionException e) {
                    assertTrue(e.getCause() instanceof SSLHandshakeException, e.getCause().toString());
                }
                assertThrows(SSLHandshakeException.class, () -> server.getOutputStream().write(REQUEST));
                // Only the checks called the verifier, the first and the one that rejected: the renegotiation resumed a
                // session.
                assertEquals(verificationsBefore + 2, pair.server.verifications.get(),
                        "the renegotiation was not abbreviated");
            }
        } finally {
            threads.shutdownNow();
        }
    }

    private static void awaitQuietly(CountDownLatch latch, long millis) {
        try {
            latch.await(millis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void echo(SSLSocket socket) throws IOException {
        socket.getOutputStream().write(REQUEST);
        assertEquals(RESPONSE, socket.getInputStream().read());
    }

    // A harness that cannot advance reports where it stopped, instead of looping inside the bounded exchange.
    @Test
    void engineHarness_reportsALackOfProgress() throws Exception {
        SSLEngine stuck = mock(SSLEngine.class);
        when(stuck.getHandshakeStatus()).thenReturn(HandshakeStatus.NEED_WRAP);
        when(stuck.wrap(any(ByteBuffer.class), any(ByteBuffer.class)))
                .thenReturn(new SSLEngineResult(SSLEngineResult.Status.BUFFER_OVERFLOW, HandshakeStatus.NEED_WRAP, 0, 0));

        IllegalStateException failure =
                assertThrows(IllegalStateException.class, () -> new Side(stuck, REQUEST).send(true));

        assertTrue(failure.getMessage().contains("BUFFER_OVERFLOW"), failure.getMessage());
        assertTrue(failure.getMessage().contains("network buffer position 0"), failure.getMessage());
    }

    private enum Policy { VERIFIER, ACCEPTED_ID_SUPPLIER, ACCEPT_ANY }

    // The trust manager that JSSE uses is the one that checks a resumed session: each way of choosing a policy
    // through the factory applies its current state, on the same source, to the second connection.
    @ParameterizedTest
    @CsvSource({
            "TLSv1.2, VERIFIER", "TLSv1.2, ACCEPTED_ID_SUPPLIER", "TLSv1.2, ACCEPT_ANY",
            "TLSv1.3, VERIFIER", "TLSv1.3, ACCEPTED_ID_SUPPLIER", "TLSv1.3, ACCEPT_ANY"
    })
    void everyPolicyOfTheFactory_isAppliedAgainToAResumedSession(String protocol, Policy policy) throws Exception {
        Peer client = newPeer("client");
        Peer server = newPeer("server");
        java.util.concurrent.atomic.AtomicReference<java.util.Set<SpiffeId>> accepted =
                new java.util.concurrent.atomic.AtomicReference<>(java.util.Collections.singleton(
                        SpiffeId.fromSegments(TlsSessionResumptionTest.DOMAIN, "client")));
        SslContextOptions.SslContextOptionsBuilder options = SslContextOptions.builder()
                .sslProtocol(protocol).x509Source(server);
        if (policy == Policy.VERIFIER) {
            options.spiffeIdVerifier((id, chain) -> server.verifier.verify(id, chain));
        } else if (policy == Policy.ACCEPTED_ID_SUPPLIER) {
            options.acceptedSpiffeIdsSupplier(accepted::get);
        } else {
            options.acceptAnySpiffeId();
        }
        SSLContext serverContext = SpiffeSslContextFactory.getSslContext(options.build());
        SSLContext clientContext = client.newContext(protocol, false);

        new Engines(clientContext, serverContext, protocol).exchange().assertSucceeded();
        if (policy == Policy.VERIFIER) {
            server.verifier = SpiffeIdVerifier.acceptId(SpiffeId.fromSegments(TlsSessionResumptionTest.DOMAIN, "other"));
        } else if (policy == Policy.ACCEPTED_ID_SUPPLIER) {
            accepted.set(java.util.Collections.singleton(
                    SpiffeId.fromSegments(TlsSessionResumptionTest.DOMAIN, "other")));
        } else {
            server.bundle = new X509Bundle(TlsSessionResumptionTest.DOMAIN);
        }

        Engines resumed = new Engines(clientContext, serverContext, protocol).exchange();

        assertTrue(resumed.server.failure instanceof SSLHandshakeException, () -> "outcome: " + resumed.server.failure);
        assertEquals(0, resumed.server.received);
        assertEquals(1, client.bundleLookups.get(), "the session was not resumed");
    }

    // A method that is not delegated would silently act on the wrapper's own unused state.
    @Test
    void wrappersOverrideEveryPublicMethodOfTheRunningJdk() {
        // SSLEngine implements these in terms of other methods, or from its constructor arguments.
        List<String> inherited = Arrays.asList(
                "wrap[class java.nio.ByteBuffer, class java.nio.ByteBuffer]",
                "wrap[class [Ljava.nio.ByteBuffer;, class java.nio.ByteBuffer]",
                "unwrap[class java.nio.ByteBuffer, class java.nio.ByteBuffer]",
                "unwrap[class java.nio.ByteBuffer, class [Ljava.nio.ByteBuffer;]",
                "getPeerHost[]", "getPeerPort[]");
        List<String> missing = new ArrayList<>();
        for (Class<?> wrapper : new Class<?>[]{RevalidatingSslEngine.class, RevalidatingSslSocket.class,
                RevalidatingSslServerSocket.class}) {
            for (Class<?> type = wrapper.getSuperclass(); type != Object.class; type = type.getSuperclass()) {
                for (Method method : type.getDeclaredMethods()) {
                    int modifiers = method.getModifiers();
                    String signature = method.getName() + Arrays.toString(method.getParameterTypes());
                    if (Modifier.isPublic(modifiers) && !Modifier.isStatic(modifiers) && !Modifier.isFinal(modifiers)
                            && !method.isSynthetic() && !inherited.contains(signature) && !declares(wrapper, method)) {
                        missing.add(wrapper.getSimpleName() + "." + signature);
                    }
                }
            }
        }
        assertTrue(missing.isEmpty(), () -> "not delegated: " + missing);
    }

    private static boolean declares(Class<?> type, Method method) {
        try {
            type.getDeclaredMethod(method.getName(), method.getParameterTypes());
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    private static Peer newPeer(String name) throws Exception {
        return new Peer(authority, authority.issueSvid(name, Instant.now().plus(1, ChronoUnit.HOURS)));
    }

    // The peer's leaf certificate, or null for an anonymous peer.
    private static X509Certificate peerOf(SSLSession session) {
        try {
            return (X509Certificate) session.getPeerCertificates()[0];
        } catch (SSLPeerUnverifiedException anonymous) {
            return null;
        }
    }

    // Outcome of one connection. A byte count or value of zero means that nothing was read.
    private static final class Exchange {
        volatile int serverRead;
        volatile int clientRead;
        volatile SSLSession clientSession;
        volatile X509Certificate serverPeer;
        volatile Throwable clientFailure;
        volatile Throwable serverFailure;

        void assertSucceeded() {
            assertNull(clientFailure);
            assertNull(serverFailure);
            assertEquals(REQUEST, serverRead);
            assertEquals(RESPONSE, clientRead);
        }
    }

    // Uses only the streams, so that handshakes start implicitly.
    private static final class Sockets implements AutoCloseable {
        private final SSLServerSocket listener;
        private final ExecutorService executor = Executors.newSingleThreadExecutor();
        private final String protocol;

        Sockets(SSLContext context, String protocol, boolean needClientAuth) throws IOException {
            this.protocol = protocol;
            listener = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(0, 1, InetAddress.getLoopbackAddress());
            listener.setSoTimeout(TIMEOUT_MILLIS);
            listener.setEnabledProtocols(new String[]{protocol});
            listener.setNeedClientAuth(needClientAuth);
        }

        Future<?> acceptAndEcho(Exchange exchange) {
            return executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(TIMEOUT_MILLIS);
                    exchange.serverRead = socket.getInputStream().read();
                    if (exchange.serverRead == REQUEST) {
                        exchange.serverPeer = peerOf(socket.getSession());
                        socket.getOutputStream().write(RESPONSE);
                    }
                } catch (IOException e) {
                    exchange.serverFailure = e;
                }
            });
        }

        // Serves up to two requests on one connection, then waits for the client to close it.
        Future<?> acceptAndEchoTwice() {
            return executor.submit(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(TIMEOUT_MILLIS);
                    for (int i = 0; i < 2 && socket.getInputStream().read() == REQUEST; i++) {
                        socket.getOutputStream().write(RESPONSE);
                    }
                    // Stay open until the client closes: a TLS 1.2 renegotiation that the client started may
                    // still be exchanging handshake records, and closing first resets the connection under it.
                    socket.getInputStream().read();
                } catch (IOException ignored) {
                    // The client may close the connection while the server is reading.
                }
            });
        }

        SSLSocket connect(SSLContext context) throws IOException {
            SSLSocket socket = (SSLSocket) context.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
            socket.setSoTimeout(TIMEOUT_MILLIS);
            socket.setEnabledProtocols(new String[]{protocol});
            return socket;
        }

        Exchange exchange(SSLContext clientContext) throws Exception {
            Exchange exchange = new Exchange();
            Future<?> server = acceptAndEcho(exchange);
            try (SSLSocket socket = connect(clientContext)) {
                socket.getOutputStream().write(REQUEST);
                int response = socket.getInputStream().read();
                exchange.clientRead = Math.max(response, 0);
                exchange.clientSession = socket.getSession();
            } catch (IOException e) {
                exchange.clientFailure = e;
            }
            server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
            return exchange;
        }

        @Override
        public void close() throws IOException {
            executor.shutdownNow();
            listener.close();
        }
    }

    private static final class Side {
        final SSLEngine engine;
        final ByteBuffer network = ByteBuffer.allocate(1 << 17);
        final ByteBuffer application = ByteBuffer.allocate(1 << 15);
        final byte message;
        boolean sent;
        boolean finished;
        boolean receivedBeforeFinished;
        int received;
        SSLException failure;

        Side(SSLEngine engine, byte message) {
            this.engine = engine;
            this.message = message;
        }

        private void runTasks() {
            Runnable task;
            while ((task = engine.getDelegatedTask()) != null) {
                task.run();
            }
        }

        private void track(SSLEngineResult result) {
            finished |= result.getHandshakeStatus() == HandshakeStatus.FINISHED;
            runTasks();
        }

        // Unwraps everything the peer has sent before this side wraps anything in response.
        void receive(Side from) throws SSLException {
            // Through Buffer: ByteBuffer.flip() returns ByteBuffer only from Java 9 on.
            ((java.nio.Buffer) from.network).flip();
            try {
                while (from.network.hasRemaining()) {
                    int position = from.network.position();
                    SSLEngineResult result = engine.unwrap(from.network, application);
                    if (result.bytesProduced() > 0) {
                        received += result.bytesProduced();
                        receivedBeforeFinished |= !finished
                                && result.getHandshakeStatus() != HandshakeStatus.FINISHED;
                    }
                    track(result);
                    if (from.network.position() == position) {
                        break;
                    }
                }
            } finally {
                from.network.compact();
            }
        }

        void send(boolean mayStartData) throws SSLException {
            while (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                HandshakeStatus before = engine.getHandshakeStatus();
                int positionBefore = network.position();
                SSLEngineResult result = engine.wrap(ByteBuffer.allocate(0), network);
                if (result.getStatus() != SSLEngineResult.Status.OK
                        || (network.position() == positionBefore && result.getHandshakeStatus() == before)) {
                    throw new IllegalStateException("the handshake does not progress: " + result
                            + ", network buffer position " + network.position() + " of " + network.limit()
                            + ", application buffer position " + application.position());
                }
                track(result);
                if (engine.isOutboundDone()) {
                    return;
                }
            }
            if (!sent && mayStartData && engine.getHandshakeStatus() == HandshakeStatus.NOT_HANDSHAKING) {
                SSLEngineResult result = engine.wrap(ByteBuffer.wrap(new byte[]{message}), network);
                sent = result.bytesConsumed() == 1;
                track(result);
            }
        }
    }

    // A mutual TLS exchange between two engines in memory. The client sends first, in the same flight as the
    // end of its handshake when the protocol allows it, and the server responds. It stops at the first failure.
    private static final class Engines {
        final Side client;
        final Side server;

        Engines(SSLContext clientContext, SSLContext serverContext, String protocol) {
            this(clientContext.createSSLEngine("localhost", 443), serverContext.createSSLEngine(), protocol);
        }

        Engines(SSLEngine clientEngine, SSLEngine serverEngine, String protocol) {
            clientEngine.setUseClientMode(true);
            serverEngine.setUseClientMode(false);
            serverEngine.setNeedClientAuth(true);
            clientEngine.setEnabledProtocols(new String[]{protocol});
            serverEngine.setEnabledProtocols(new String[]{protocol});
            client = new Side(clientEngine, REQUEST);
            server = new Side(serverEngine, RESPONSE);
        }

        Engines exchange() throws SSLException {
            client.engine.beginHandshake();
            server.engine.beginHandshake();
            for (int i = 0; i < 20 && (client.received == 0 || server.received == 0); i++) {
                if (!step(client, () -> client.send(true)) || !step(server, () -> server.receive(client))
                        || !step(server, () -> server.send(server.received > 0))
                        || !step(client, () -> client.receive(server))) {
                    break;
                }
            }
            return this;
        }

        private interface Operation {
            void run() throws SSLException;
        }

        private static boolean step(Side side, Operation operation) {
            try {
                operation.run();
                return true;
            } catch (SSLException e) {
                side.failure = e;
                return false;
            }
        }

        void assertSucceeded() {
            assertNull(client.failure);
            assertNull(server.failure);
            assertEquals(1, client.received);
            assertEquals(1, server.received);
            // The bytes that arrived are the ones the other side sent, not only the right number of them.
            assertEquals(RESPONSE, client.application.get(0));
            assertEquals(REQUEST, server.application.get(0));
        }
    }
}
