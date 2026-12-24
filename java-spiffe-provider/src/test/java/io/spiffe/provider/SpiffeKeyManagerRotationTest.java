package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import io.spiffe.provider.TlsSessionResumptionTest.SocketServer;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.svid.x509svid.X509SvidSource;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import java.lang.ref.Reference;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static io.spiffe.provider.SpiffeProviderConstants.DEFAULT_ALIAS;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests that {@link SpiffeKeyManager} gives one handshake the private key and the certificate chain of the same SVID
 * when the SVID rotates between the reads that the handshake makes.
 */
@Timeout(60)
class SpiffeKeyManagerRotationTest {

    private static Authority authority;
    private static X509Svid first;
    private static X509Svid second;
    private static X509Svid rsa;

    @BeforeAll
    static void issueSvids() throws Exception {
        authority = new Authority();
        Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
        first = authority.issueSvid("rotating", notAfter);
        second = authority.issueSvid("rotating", notAfter);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        rsa = authority.issueSvid("rotating", notAfter, generator.generateKeyPair());
    }

    // Returns the next SVID from the given read on, and fails after it is closed.
    private static final class RotatingSource implements X509SvidSource {
        private final X509Svid next;
        private final int rotateAt;
        private X509Svid current;
        private boolean closed;
        private boolean failNextRead;
        private int reads;

        RotatingSource(X509Svid current, X509Svid next, int rotateAt) {
            this.current = current;
            this.next = next;
            this.rotateAt = rotateAt;
        }

        // Rotates only when a test calls rotate().
        RotatingSource(X509Svid current) {
            this(current, null, Integer.MAX_VALUE);
        }

        @Override
        public synchronized X509Svid getX509Svid() {
            if (closed) {
                throw new IllegalStateException("closed");
            }
            if (failNextRead) {
                failNextRead = false;
                throw new IllegalStateException("temporary failure");
            }
            if (++reads == rotateAt) {
                current = next;
            }
            return current;
        }

        synchronized void rotate(X509Svid svid) {
            current = svid;
        }

        synchronized void failNextRead() {
            failNextRead = true;
        }

        synchronized void close() {
            closed = true;
        }

        synchronized int reads() {
            return reads;
        }
    }

    enum Choose {
        CLIENT_SOCKET {
            @Override
            String alias(SpiffeKeyManager keyManager, String keyType) {
                return keyManager.chooseClientAlias(new String[]{keyType}, null, null);
            }
        },
        CLIENT_ENGINE {
            @Override
            String alias(SpiffeKeyManager keyManager, String keyType) {
                return keyManager.chooseEngineClientAlias(new String[]{keyType}, null, null);
            }
        },
        SERVER_SOCKET {
            @Override
            String alias(SpiffeKeyManager keyManager, String keyType) {
                return keyManager.chooseServerAlias(keyType, null, null);
            }
        },
        SERVER_ENGINE {
            @Override
            String alias(SpiffeKeyManager keyManager, String keyType) {
                return keyManager.chooseEngineServerAlias(keyType, null, null);
            }
        };

        abstract String alias(SpiffeKeyManager keyManager, String keyType);
    }

    @ParameterizedTest
    @EnumSource(Choose.class)
    void chosenAlias_standsForTheSvidOfItsChoice(Choose choose) {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);

        String beforeRotation = choose.alias(keyManager, "EC");
        source.rotate(second);
        String afterRotation = choose.alias(keyManager, "EC");

        assertEquals(DEFAULT_ALIAS, beforeRotation);
        assertEquals(DEFAULT_ALIAS, afterRotation);
        // Two handshakes at once, one on each side of the rotation.
        assertSame(first.getPrivateKey(), keyManager.getPrivateKey(beforeRotation));
        assertArrayEquals(second.getChainArray(), keyManager.getCertificateChain(afterRotation));
        assertArrayEquals(first.getChainArray(), keyManager.getCertificateChain(beforeRotation));
        assertSame(second.getPrivateKey(), keyManager.getPrivateKey(afterRotation));
        assertNoSvidKept(keyManager);
    }

    @ParameterizedTest
    @EnumSource(Choose.class)
    void chosenAlias_keepsTheAlgorithmThatWasChecked(Choose choose) {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);

        String alias = choose.alias(keyManager, "EC");
        source.rotate(rsa);

        assertEquals("EC", keyManager.getPrivateKey(alias).getAlgorithm());
        assertEquals("EC", keyManager.getCertificateChain(alias)[0].getPublicKey().getAlgorithm());
        assertNull(choose.alias(keyManager, "EC"));
        assertNoSvidKept(keyManager);
    }

    @Test
    void aliasThatWasNotChosen_standsForTheCurrentSvid() {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);
        String chosen = Choose.SERVER_SOCKET.alias(keyManager, "EC");
        source.rotate(second);

        assertSame(second.getPrivateKey(), keyManager.getPrivateKey(DEFAULT_ALIAS));
        assertArrayEquals(second.getChainArray(), keyManager.getCertificateChain(DEFAULT_ALIAS));
        String listed = keyManager.getServerAliases("EC", null)[0];
        assertSame(second.getPrivateKey(), keyManager.getPrivateKey(listed));

        // Those reads didn't use up the choice, and a choice serves one handshake only.
        assertSame(first.getPrivateKey(), keyManager.getPrivateKey(chosen));
        assertArrayEquals(first.getChainArray(), keyManager.getCertificateChain(chosen));
        assertSame(second.getPrivateKey(), keyManager.getPrivateKey(chosen));
        assertArrayEquals(second.getChainArray(), keyManager.getCertificateChain(chosen));
    }

    @Test
    void copyOfAChosenAlias_standsForTheCurrentSvid() {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);
        String chosen = Choose.SERVER_ENGINE.alias(keyManager, "EC");
        String copy = new String(chosen);
        source.rotate(second);

        assertSame(second.getPrivateKey(), keyManager.getPrivateKey(copy));
        assertArrayEquals(second.getChainArray(), keyManager.getCertificateChain(copy));
        assertSame(first.getPrivateKey(), keyManager.getPrivateKey(chosen));
        assertArrayEquals(first.getChainArray(), keyManager.getCertificateChain(chosen));
        assertNoSvidKept(keyManager);
    }

    // Identity hashes have 31 bits, so some tens of thousands of aliases contain two with the same one. The choices of
    // the others stay unread, like those of abandoned handshakes.
    @Test
    void aliasesWithTheSameIdentityHash_standForTheirOwnChoices() {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);
        Map<Integer, String> aliasesOfFirst = new HashMap<>();
        String ofFirst = null;
        String ofSecond = null;
        for (int i = 0; ofFirst == null && i < 1_000_000; i++) {
            source.rotate(first);
            String alias = Choose.SERVER_ENGINE.alias(keyManager, "EC");
            aliasesOfFirst.put(System.identityHashCode(alias), alias);
            source.rotate(second);
            ofSecond = Choose.SERVER_ENGINE.alias(keyManager, "EC");
            ofFirst = aliasesOfFirst.get(System.identityHashCode(ofSecond));
        }
        assertNotNull(ofFirst, "no two aliases have the same identity hash");

        assertSame(second.getPrivateKey(), keyManager.getPrivateKey(ofSecond));
        assertSame(first.getPrivateKey(), keyManager.getPrivateKey(ofFirst));
        // Releasing one of them leaves the other.
        Reference<String> choiceOfSecond = choiceOf(keyManager, ofSecond);
        dropAliases(keyManager, ofSecond);
        assertArrayEquals(first.getChainArray(), keyManager.getCertificateChain(ofFirst));
        assertFalse(keptChoices(keyManager).contains(choiceOfSecond));
    }

    @Test
    void sourceClosedAfterTheChoice_failsBothReads() {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);
        String keyNotRead = Choose.CLIENT_SOCKET.alias(keyManager, "EC");
        String chainNotRead = Choose.CLIENT_SOCKET.alias(keyManager, "EC");
        keyManager.getPrivateKey(chainNotRead);
        source.close();

        assertThrows(IllegalStateException.class, () -> keyManager.getPrivateKey(keyNotRead));
        assertThrows(IllegalStateException.class, () -> keyManager.getCertificateChain(chainNotRead));
    }

    @Test
    void sourceWithoutAnSvidAfterTheChoice_failsBothReads() {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);
        String alias = Choose.CLIENT_SOCKET.alias(keyManager, "EC");
        source.rotate(null);

        assertAll(
                () -> assertThrows(NullPointerException.class, () -> keyManager.getPrivateKey(alias)),
                () -> assertThrows(NullPointerException.class, () -> keyManager.getCertificateChain(alias)));
    }

    @ParameterizedTest(name = "private key first: {0}")
    @ValueSource(booleans = {true, false})
    void readRepeatedAfterTheSourceFailed_returnsTheChosenSvid(boolean privateKeyFirst) {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);
        String alias = Choose.CLIENT_SOCKET.alias(keyManager, "EC");

        if (privateKeyFirst) {
            assertSame(first.getPrivateKey(), keyManager.getPrivateKey(alias));
            source.failNextRead();
            assertThrows(IllegalStateException.class, () -> keyManager.getCertificateChain(alias));
            source.rotate(second);
            assertArrayEquals(first.getChainArray(), keyManager.getCertificateChain(alias));
        } else {
            assertArrayEquals(first.getChainArray(), keyManager.getCertificateChain(alias));
            source.failNextRead();
            assertThrows(IllegalStateException.class, () -> keyManager.getPrivateKey(alias));
            source.rotate(second);
            assertSame(first.getPrivateKey(), keyManager.getPrivateKey(alias));
        }
        assertNoSvidKept(keyManager);
    }

    static Stream<Arguments> callsThatChooseNoAlias() {
        return Stream.of(
                call("getPrivateKey", keyManager -> keyManager.getPrivateKey(DEFAULT_ALIAS)),
                call("getCertificateChain", keyManager -> keyManager.getCertificateChain(DEFAULT_ALIAS)),
                call("getPrivateKey, other alias", keyManager -> keyManager.getPrivateKey("other")),
                call("getCertificateChain, other alias", keyManager -> keyManager.getCertificateChain("other")),
                call("getClientAliases", keyManager -> keyManager.getClientAliases("EC", null)),
                call("getServerAliases", keyManager -> keyManager.getServerAliases("EC", null)),
                call("unsupported key type", keyManager -> assertNull(Choose.SERVER_ENGINE.alias(keyManager, "DSA"))));
    }

    private static Arguments call(String name, Consumer<SpiffeKeyManager> call) {
        return Arguments.of(name, call);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("callsThatChooseNoAlias")
    void droppedAlias_isReleasedByTheNextCall(String name, Consumer<SpiffeKeyManager> call) {
        SpiffeKeyManager keyManager = new SpiffeKeyManager(new RotatingSource(first));
        String notRead = Choose.CLIENT_SOCKET.alias(keyManager, "EC");
        String keyNotRead = Choose.CLIENT_SOCKET.alias(keyManager, "EC");
        keyManager.getCertificateChain(keyNotRead);
        assertEquals(2, keptChoices(keyManager).size());

        dropAliases(keyManager, notRead, keyNotRead);
        call.accept(keyManager);

        assertNoSvidKept(keyManager);
    }

    @Test
    void droppedAlias_isReleasedByTheNextChoice() {
        RotatingSource source = new RotatingSource(first);
        SpiffeKeyManager keyManager = new SpiffeKeyManager(source);
        dropAliases(keyManager, Choose.CLIENT_SOCKET.alias(keyManager, "EC"));

        String next = Choose.CLIENT_SOCKET.alias(keyManager, "EC");
        assertEquals(1, keptChoices(keyManager).size());

        // Also when the source has nothing to choose from anymore.
        dropAliases(keyManager, next);
        source.close();
        assertThrows(IllegalStateException.class, () -> Choose.CLIENT_SOCKET.alias(keyManager, "EC"));
        assertNoSvidKept(keyManager);
    }

    // Does by hand what the garbage collector does with the references once the aliases are unreachable. Comparing the
    // aliases here keeps them reachable until now, so that a real collection can't release their choices earlier.
    private static void dropAliases(SpiffeKeyManager keyManager, String... aliases) {
        for (String alias : aliases) {
            Reference<String> reference = choiceOf(keyManager, alias);
            reference.clear();
            reference.enqueue();
        }
    }

    static Stream<Arguments> handshakes() {
        return Stream.of("TLSv1.2", "TLSv1.3").flatMap(protocol ->
                Stream.of("client", "server").flatMap(rotatingSide ->
                        Stream.of("SSLSocket", "SSLEngine").flatMap(transport ->
                                Stream.of("EC", "RSA").map(nextKey ->
                                        Arguments.of(protocol, rotatingSide, transport, nextKey)))));
    }

    @ParameterizedTest(name = "{0}, rotating {1}, {2}, EC to {3}")
    @MethodSource("handshakes")
    void handshakeSucceedsWhereverTheRotationFalls(String protocol, String rotatingSide, String transport,
                                                   String nextKey) throws Exception {
        List<String> failures = new ArrayList<>();
        int reads = Integer.MAX_VALUE;
        // Up to a handshake that ends before the source rotates.
        for (int rotateAt = 1; rotateAt <= reads; rotateAt++) {
            RotatingSource source = new RotatingSource(first, "RSA".equals(nextKey) ? rsa : second, rotateAt);
            SpiffeKeyManager rotating = new SpiffeKeyManager(source);
            SpiffeKeyManager still = new SpiffeKeyManager(new RotatingSource(second));
            boolean clientRotates = "client".equals(rotatingSide);
            SSLContext client = newContext(protocol, clientRotates ? rotating : still);
            SSLContext server = newContext(protocol, clientRotates ? still : rotating);
            try {
                if ("SSLEngine".equals(transport)) {
                    engineHandshake(protocol, client, server);
                } else {
                    try (SocketServer sockets = new SocketServer(server, protocol)) {
                        sockets.connect(client).assertSucceeded();
                    }
                }
            } catch (AssertionError | SSLException e) {
                failures.add("rotation at read " + rotateAt + ": " + e);
            }
            reads = source.reads();
            assertNoSvidKept(rotating);
            assertNoSvidKept(still);
        }
        assertEquals(Collections.emptyList(), failures);
        assertTrue(reads >= 3, "the handshake reads the source for the alias, the key and the chain, but read it "
                + reads + " times");
    }

    private static void assertNoSvidKept(SpiffeKeyManager keyManager) {
        assertEquals(0, keyManager.chosenSvids.choices.size(), "chosen SVIDs that are still kept");
    }

    private static Reference<String> choiceOf(SpiffeKeyManager keyManager, String alias) {
        return keptChoices(keyManager).stream()
                .filter(choice -> choice.get() == alias)
                .findFirst()
                .orElseThrow(() -> new AssertionError("the choice of this alias was already released"));
    }

    private static List<Reference<String>> keptChoices(SpiffeKeyManager keyManager) {
        return keyManager.chosenSvids.choices.values().stream().flatMap(List::stream).collect(Collectors.toList());
    }

    private static SSLContext newContext(String protocol, SpiffeKeyManager keyManager) throws Exception {
        SSLContext context = SSLContext.getInstance(protocol);
        context.init(new KeyManager[]{keyManager},
                new TrustManager[]{new SpiffeTrustManager(new Peer(authority, first))}, null);
        return context;
    }

    // A mutual TLS handshake between two engines in memory.
    private static void engineHandshake(String protocol, SSLContext clientContext, SSLContext serverContext)
            throws SSLException {
        SSLEngine client = clientContext.createSSLEngine("localhost", 443);
        client.setUseClientMode(true);
        client.setEnabledProtocols(new String[]{protocol});
        SSLEngine server = serverContext.createSSLEngine();
        server.setUseClientMode(false);
        server.setNeedClientAuth(true);
        server.setEnabledProtocols(new String[]{protocol});
        client.beginHandshake();
        server.beginHandshake();

        ByteBuffer toServer = ByteBuffer.allocate(1 << 17);
        ByteBuffer toClient = ByteBuffer.allocate(1 << 17);
        // More rounds than a handshake takes. Each one ends when neither engine can go on without the other.
        for (int round = 0; round < 10; round++) {
            wrap(client, toServer);
            unwrap(server, toServer);
            wrap(server, toClient);
            unwrap(client, toClient);
        }
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, client.getHandshakeStatus());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, server.getHandshakeStatus());
        assertEquals(1, client.getSession().getPeerCertificates().length);
        assertEquals(1, server.getSession().getPeerCertificates().length);
    }

    private static void wrap(SSLEngine engine, ByteBuffer network) throws SSLException {
        boolean progress = true;
        while (progress && engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
            progress = engine.wrap(ByteBuffer.allocate(0), network).bytesProduced() > 0;
            runTasks(engine);
        }
    }

    // Leaves what the engine doesn't consume, because it has to wrap first, for the next round.
    private static void unwrap(SSLEngine engine, ByteBuffer network) throws SSLException {
        // Through Buffer: ByteBuffer.flip() returns ByteBuffer only from Java 9 on.
        ((Buffer) network).flip();
        boolean progress = true;
        while (progress && network.hasRemaining()) {
            progress = engine.unwrap(network, ByteBuffer.allocate(1 << 15)).bytesConsumed() > 0;
            runTasks(engine);
        }
        network.compact();
    }

    private static void runTasks(SSLEngine engine) {
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null) {
            task.run();
        }
    }
}
