package io.spiffe.provider;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Connection;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import io.spiffe.provider.TlsSessionResumptionTest.SocketServer;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.workloadapi.X509Source;
import org.junit.jupiter.api.Test;

import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import java.lang.reflect.Field;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static io.spiffe.provider.SpiffeProviderConstants.SSL_SPIFFE_ACCEPT_PROPERTY;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SpiffeTrustManagerFactoryTest {

    @Test
    void engineGetTrustManagers() throws Exception {
        System.setProperty(SSL_SPIFFE_ACCEPT_PROPERTY, "spiffe://example.org/test1|spiffe://example.org/test2" );

        // init singleton with an instance
        Field field = X509SourceManager.class.getDeclaredField("x509Source");
        field.setAccessible(true);
        X509Source source = new X509SourceStub();
        field.set(null, source);

        TrustManager[] trustManagers = new SpiffeTrustManagerFactory().engineGetTrustManagers();
        SpiffeTrustManager trustManager = (SpiffeTrustManager) trustManagers[0];

        BundleSource<X509Bundle> bundleSource = getX509BundleBundleSource(trustManager);
        SpiffeIdVerifier spiffeIdVerifier = getSpiffeIdVerifier(trustManager);

        TrustDomain trustDomain = TrustDomain.parse("example.org");
        assertEquals(source.getBundleForTrustDomain(trustDomain), bundleSource.getBundleForTrustDomain(trustDomain));
        assertDoesNotThrow(() -> spiffeIdVerifier.verify(SpiffeId.parse("spiffe://example.org/test1"), null));
        assertDoesNotThrow(() -> spiffeIdVerifier.verify(SpiffeId.parse("spiffe://example.org/test2"), null));
        assertThrows(SpiffeVerificationException.class, () -> spiffeIdVerifier.verify(SpiffeId.parse("spiffe://example.org/test3"), null));
    }


    @Test
    void testEngineGetTrustManagers_withCustomSource() throws NoSuchFieldException, IllegalAccessException, BundleNotFoundException {
        System.setProperty(SSL_SPIFFE_ACCEPT_PROPERTY, "spiffe://example.org/test1|spiffe://example.org/test2" );

        X509Source source = new X509SourceStub();
        TrustManager[] trustManagers = new SpiffeTrustManagerFactory().engineGetTrustManagers(source);
        SpiffeTrustManager trustManager = (SpiffeTrustManager) trustManagers[0];

        BundleSource<X509Bundle> bundleSource = getX509BundleBundleSource(trustManager);
        SpiffeIdVerifier spiffeIdVerifier = getSpiffeIdVerifier(trustManager);

        TrustDomain trustDomain = TrustDomain.parse("example.org");
        assertEquals(source.getBundleForTrustDomain(trustDomain), bundleSource.getBundleForTrustDomain(trustDomain));
        assertDoesNotThrow(() -> spiffeIdVerifier.verify(SpiffeId.parse("spiffe://example.org/test1"), null));
        assertDoesNotThrow(() -> spiffeIdVerifier.verify(SpiffeId.parse("spiffe://example.org/test2"), null));
        assertThrows(SpiffeVerificationException.class, () -> spiffeIdVerifier.verify(SpiffeId.parse("spiffe://example.org/test3"), null));
    }

    @Test
    void engineGetTrustManagersAcceptAnySpiffeId() throws NoSuchFieldException, IllegalAccessException {
        X509Source source = new X509SourceStub();
        TrustManager[] trustManagers = new SpiffeTrustManagerFactory().engineGetTrustManagersAcceptAnySpiffeId(source);
        SpiffeTrustManager trustManager = (SpiffeTrustManager) trustManagers[0];
        SpiffeIdVerifier spiffeIdVerifier = getSpiffeIdVerifier(trustManager);
        assertDoesNotThrow(() -> spiffeIdVerifier.verify(SpiffeId.parse("spiffe://example.org/" + UUID.randomUUID()), null));
    }

    @Test
    void engineGetTrustManagersAcceptAnySpiffeId_nullParameter() {
        try {
            new SpiffeTrustManagerFactory().engineGetTrustManagersAcceptAnySpiffeId(null);
        } catch (NullPointerException e) {
            assertEquals("x509BundleSource must not be null", e.getMessage());
        }
    }

    @Test
    void engineGetTrustManagers_nullParameter() {
        try {
            new SpiffeTrustManagerFactory().engineGetTrustManagers(null);
        } catch (NullPointerException e) {
            assertEquals("x509BundleSource must not be null", e.getMessage());
        }
    }

    @Test
    void engineGetTrustManagers_nullParameters() {
        try {
            new SpiffeTrustManagerFactory().engineGetTrustManagers(null, null);
        } catch (NullPointerException e) {
            assertEquals("x509BundleSource must not be null", e.getMessage());
        }
    }

    @Test
    void engineGetTrustManagers_nullSupplier() {
        X509Source source = new X509SourceStub();
        try {
            new SpiffeTrustManagerFactory().engineGetTrustManagers(source, null);
        } catch (NullPointerException e) {
            assertEquals("acceptedSpiffeIdsSupplier must not be null", e.getMessage());
        }
    }

    @Test
    void forSource_returnsTrustManagerBackedByTheSourceAndVerifier() throws Exception {
        X509Source source = new X509SourceStub();
        SpiffeIdVerifier verifier = SpiffeIdVerifier.acceptId(SpiffeId.parse("spiffe://example.org/test2"));

        TrustManagerFactory factory = SpiffeTrustManagerFactory.forSource(source, verifier);
        factory.init((KeyStore) null);
        TrustManager[] trustManagers = factory.getTrustManagers();

        assertEquals(SpiffeProviderConstants.ALGORITHM, factory.getAlgorithm());
        assertEquals(1, trustManagers.length);
        SpiffeTrustManager trustManager = (SpiffeTrustManager) trustManagers[0];
        assertSame(source, getX509BundleBundleSource(trustManager));
        assertSame(verifier, getSpiffeIdVerifier(trustManager));
        assertSame(trustManager, factory.getTrustManagers()[0]);
    }

    @Test
    void forSource_rejectsPeerNotAcceptedByTheVerifier() throws Exception {
        Authority authority = new Authority();
        Peer peer = new Peer(authority, authority.issueSvid("server", Instant.now().plus(1, ChronoUnit.HOURS)));
        X509Certificate[] peerChain = peer.getX509Svid().getChainArray();

        TrustManagerFactory acceptingFactory = SpiffeTrustManagerFactory.forSource(peer,
                SpiffeIdVerifier.acceptId(peer.getX509Svid().getSpiffeId()));
        TrustManagerFactory rejectingFactory = SpiffeTrustManagerFactory.forSource(peer,
                SpiffeIdVerifier.acceptId(SpiffeId.parse("spiffe://example.org/other")));
        rejectingFactory.init(new ManagerFactoryParameters() { });

        SpiffeTrustManager accepting = (SpiffeTrustManager) acceptingFactory.getTrustManagers()[0];
        SpiffeTrustManager rejecting = (SpiffeTrustManager) rejectingFactory.getTrustManagers()[0];
        assertDoesNotThrow(() -> accepting.checkServerTrusted(peerChain, "EC"));
        assertThrows(CertificateException.class, () -> rejecting.checkServerTrusted(peerChain, "EC"));
    }

    @Test
    void forSource_handshakeWithContextsInitializedFromTheFactories() throws Exception {
        Authority authority = new Authority();
        Instant notAfter = Instant.now().plus(1, ChronoUnit.HOURS);
        Peer client = new Peer(authority, authority.issueSvid("client", notAfter));
        Peer server = new Peer(authority, authority.issueSvid("server", notAfter));
        SpiffeId clientId = client.getX509Svid().getSpiffeId();
        SpiffeId serverId = server.getX509Svid().getSpiffeId();

        SSLContext serverContext = newContext(server, SpiffeIdVerifier.acceptId(clientId));
        try (SocketServer sockets = new SocketServer(serverContext, "TLSv1.3")) {
            Connection accepted = sockets.connect(newContext(client, SpiffeIdVerifier.acceptId(serverId)));
            accepted.assertSucceeded();
            assertEquals(server.getX509Svid().getLeaf(), accepted.client.getPeerCertificates()[0]);
            assertEquals(client.getX509Svid().getLeaf(), accepted.server.getPeerCertificates()[0]);

            Connection rejected = sockets.connect(newContext(client,
                    SpiffeIdVerifier.acceptId(SpiffeId.fromSegments(serverId.getTrustDomain(), "other"))));
            assertTrue(rejected.clientFailure instanceof SSLHandshakeException,
                    () -> "unexpected outcome: " + rejected.clientFailure);
        }
    }

    @Test
    void forSource_nullSource() {
        NullPointerException e = assertThrows(NullPointerException.class,
                () -> SpiffeTrustManagerFactory.forSource(null, SpiffeIdVerifier.acceptAny()));
        assertEquals("x509BundleSource must not be null", e.getMessage());
    }

    @Test
    void forSource_nullVerifier() {
        X509Source source = new X509SourceStub();
        NullPointerException e = assertThrows(NullPointerException.class,
                () -> SpiffeTrustManagerFactory.forSource(source, null));
        assertEquals("spiffeIdVerifier must not be null", e.getMessage());
    }

    private static SSLContext newContext(X509Source source, SpiffeIdVerifier verifier) throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(SpiffeKeyManagerFactory.forSource(source).getKeyManagers(),
                SpiffeTrustManagerFactory.forSource(source, verifier).getTrustManagers(), null);
        return context;
    }

    private BundleSource<X509Bundle> getX509BundleBundleSource(SpiffeTrustManager trustManager) throws NoSuchFieldException, IllegalAccessException {
        Field bundleField = SpiffeTrustManager.class.getDeclaredField("x509BundleSource");
        bundleField.setAccessible(true);
        return (BundleSource<X509Bundle>) bundleField.get(trustManager);
    }

    private SpiffeIdVerifier getSpiffeIdVerifier(SpiffeTrustManager trustManager) throws NoSuchFieldException, IllegalAccessException {
        Field spiffeIdVerifierField = SpiffeTrustManager.class.getDeclaredField("spiffeIdVerifier");
        spiffeIdVerifierField.setAccessible(true);
        return (SpiffeIdVerifier) spiffeIdVerifierField.get(trustManager);
    }
}