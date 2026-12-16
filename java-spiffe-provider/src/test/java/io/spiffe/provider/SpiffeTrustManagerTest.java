package io.spiffe.provider;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.internal.CertificateUtils;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.utils.CertAndKeyPair;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import static io.spiffe.utils.X509CertificateTestUtils.createCertificate;
import static io.spiffe.utils.X509CertificateTestUtils.createCertificateWithKeyUsage;
import static io.spiffe.utils.X509CertificateTestUtils.createCertificateWithUriSans;
import static io.spiffe.utils.X509CertificateTestUtils.createCertificateWithoutKeyUsage;
import static io.spiffe.utils.X509CertificateTestUtils.createRootCA;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.when;

public class SpiffeTrustManagerTest {

    @Mock
    BundleSource<X509Bundle> bundleSource;

    static X509Certificate[] chain;
    static X509Bundle bundleKnown;
    static X509Bundle bundleUnknown;

    Set<SpiffeId> acceptedSpiffeIds;

    SpiffeTrustManager spiffeTrustManager;

    @BeforeAll
    static void setupClass() throws Exception {
        final String subject = "C = US, O = SPIRE";
        final String issuerSubject = "C = US, O = SPIFFE";

        final TrustDomain trustDomain = TrustDomain.parse("spiffe://example.org");
        final SpiffeId spiffeIdRoot = trustDomain.newSpiffeId();
        final SpiffeId spiffeIdHost1 = SpiffeId.fromSegments(trustDomain, "host1");
        final SpiffeId spiffeIdHost2 = SpiffeId.fromSegments(trustDomain, "host2");
        final SpiffeId spiffeIdTest = SpiffeId.fromSegments(trustDomain, "test");

        final CertAndKeyPair rootCa = createRootCA(issuerSubject, spiffeIdRoot.toString());
        final CertAndKeyPair otherRootCa = createRootCA(issuerSubject, spiffeIdRoot.toString());

        final CertAndKeyPair intermediate1 = createCertificate(subject, issuerSubject, spiffeIdHost1.toString(), rootCa, true);
        final CertAndKeyPair intermediate2 = createCertificate(subject, subject, spiffeIdHost2.toString(), intermediate1, true);
        final CertAndKeyPair leaf = createCertificate(subject, subject, spiffeIdTest.toString(), intermediate2, false);

        chain = new X509Certificate[]{leaf.getCertificate(), intermediate2.getCertificate(), intermediate1.getCertificate()};

        bundleKnown = X509Bundle.parse(trustDomain, rootCa.getCertificate().getEncoded());
        bundleUnknown = X509Bundle.parse(trustDomain, otherRootCa.getCertificate().getEncoded());
    }

    @BeforeEach
    void setupMocks() {
        MockitoAnnotations.initMocks(this);
        spiffeTrustManager = new SpiffeTrustManager(bundleSource, () -> acceptedSpiffeIds);
    }

    @Test
    void testCreateSpiffeTrustManager_nullSource() {
        try {
            new SpiffeTrustManager(null);
            fail();
        } catch (Exception e) {
            assertEquals("x509BundleSource must not be null", e.getMessage());
        }
    }

    @Test
    void testCreateSpiffeTrustManager_nullSupplier() {
        try {
            new SpiffeTrustManager(bundleSource, (Supplier<Set<SpiffeId>>) null);
            fail();
        } catch (Exception e) {
            assertEquals("acceptedSpiffeIdsSupplier must not be null", e.getMessage());
        }
    }

    @Test
    void testCreateSpiffeTrustManager_nullSpiffeIdVerifier() {
        try {
            new SpiffeTrustManager(bundleSource, (SpiffeIdVerifier) null);
            fail();
        } catch (Exception e) {
            assertEquals("spiffeIdVerifier must not be null", e.getMessage());
        }
    }

    @Test
    void testCreateSpiffeTrustManager_nullParameters() {
        try {
            new SpiffeTrustManager(null, (Supplier<Set<SpiffeId>>) null);
            fail();
        } catch (Exception e) {
            assertEquals("x509BundleSource must not be null", e.getMessage());
        }

        try {
            new SpiffeTrustManager(null, (SpiffeIdVerifier) null);
            fail();
        } catch (Exception e) {
            assertEquals("x509BundleSource must not be null", e.getMessage());
        }
    }

    @Test
    void test_checkClientTrustedMethods_Success() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleKnown);

        try {
            spiffeTrustManager.checkClientTrusted(chain, "");
            spiffeTrustManager.checkClientTrusted(chain, "", new Socket());
            spiffeTrustManager.checkClientTrusted(chain, "", getSslEngineStub());
        } catch (CertificateException e) {
            fail(e);
        }
    }

    @Test
    void test_checkClientTrustedMethods_ChainCannotVerify() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleUnknown);

        try {
            spiffeTrustManager.checkClientTrusted(chain, "");
            fail();
        } catch (CertificateException e) {
            assertEquals("Cert chain cannot be verified", e.getMessage());
        }

        try {
            spiffeTrustManager.checkClientTrusted(chain, "", new Socket());
            fail();
        } catch (CertificateException e) {
            assertEquals("Cert chain cannot be verified", e.getMessage());
        }

        try {
            spiffeTrustManager.checkClientTrusted(chain, "", getSslEngineStub());
            fail();
        } catch (CertificateException e) {
            assertEquals("Cert chain cannot be verified", e.getMessage());
        }
    }

    @Test
    void test_checkClientTrustedMethods_ChainIsNull() throws CertificateException {
        try {
            spiffeTrustManager.checkClientTrusted(null, "");
            fail();
        } catch (NullPointerException e) {
            assertEquals("chain must not be null", e.getMessage());
        }

        try {
            spiffeTrustManager.checkClientTrusted(null, "", new Socket());
            fail();
        } catch (NullPointerException e) {
            assertEquals("chain must not be null", e.getMessage());
        }

        try {
            spiffeTrustManager.checkClientTrusted(null, "", getSslEngineStub());
            fail();
        } catch (NullPointerException e) {
            assertEquals("chain must not be null", e.getMessage());
        }
    }

    @Test
    void test_checkServerTrustedMethods_Success() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleKnown);

        try {
            spiffeTrustManager.checkServerTrusted(chain, "");
            spiffeTrustManager.checkServerTrusted(chain, "", new Socket());
            spiffeTrustManager.checkServerTrusted(chain, "", getSslEngineStub());
        } catch (CertificateException e) {
            fail(e);
        }
    }

    @Test
    void test_checkServerTrustedMethods_ChainCannotVerify() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleUnknown);

        try {
            spiffeTrustManager.checkServerTrusted(chain, "");
            fail();
        } catch (CertificateException e) {
            assertEquals("Cert chain cannot be verified", e.getMessage());
        }

        try {
            spiffeTrustManager.checkServerTrusted(chain, "", new Socket());
            fail();
        } catch (CertificateException e) {
            assertEquals("Cert chain cannot be verified", e.getMessage());
        }

        try {
            spiffeTrustManager.checkServerTrusted(chain, "", getSslEngineStub());
            fail();
        } catch (CertificateException e) {
            assertEquals("Cert chain cannot be verified", e.getMessage());
        }
    }

    @Test
    void test_checkServerTrustedMethods_ChainIsNull() throws CertificateException {
        try {
            spiffeTrustManager.checkServerTrusted(null, "");
            fail();
        } catch (NullPointerException e) {
            assertEquals("chain must not be null", e.getMessage());
        }

        try {
            spiffeTrustManager.checkServerTrusted(null, "", new Socket());
            fail();
        } catch (NullPointerException e) {
            assertEquals("chain must not be null", e.getMessage());
        }

        try {
            spiffeTrustManager.checkServerTrusted(null, "", getSslEngineStub());
            fail();
        } catch (NullPointerException e) {
            assertEquals("chain must not be null", e.getMessage());
        }
    }

    @Test
    void checkClientTrusted_noBundleForTrustDomain_ThrowCertificateException() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));

        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenThrow(new BundleNotFoundException("Bundle not found"));

        try {
            spiffeTrustManager.checkClientTrusted(chain, "");
            fail();
        } catch (CertificateException e) {
            assertEquals("Bundle not found", e.getMessage());
        }
    }

    @Test
    void checkServerTrusted_noBundleForTrustDomain_ThrowCertificateException() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenThrow(new BundleNotFoundException("Bundle not found"));

        try {
            spiffeTrustManager.checkServerTrusted(chain, "");
            fail();
        } catch (CertificateException e) {
            assertEquals("Bundle not found", e.getMessage());
        }
    }

    @Test
    void checkClientTrusted_passCertificateWithNonAcceptedSpiffeId_ThrowCertificateException() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/other"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleKnown);

        try {
            spiffeTrustManager.checkClientTrusted(chain, "");
            fail("CertificateException was expected");
        } catch (CertificateException e) {
            assertEquals("SPIFFE ID spiffe://example.org/test in X.509 certificate is not accepted", e.getMessage());
        }
    }

    @Test
    void checkClientTrusted_acceptyAnySpiffeId() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/other"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleKnown);

        spiffeTrustManager = new SpiffeTrustManager(bundleSource);

        try {
            spiffeTrustManager.checkClientTrusted(chain, "");
        } catch (CertificateException e) {
            fail(e);
        }
    }

    @Test
    void checkServerTrusted_acceptyAnySpiffeId() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/other"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleKnown);

        spiffeTrustManager = new SpiffeTrustManager(bundleSource);

        try {
            spiffeTrustManager.checkClientTrusted(chain, "");
        } catch (CertificateException e) {
            fail(e);
        }
    }

    @Test
    void checkServerTrusted_passCertificateWithNonAcceptedSpiffeId_ThrowCertificateException() throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(SpiffeId.parse("spiffe://example.org/other"));
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleKnown);

        try {
            spiffeTrustManager.checkServerTrusted(chain, "");
            fail("CertificateException was expected");
        } catch (CertificateException e) {
            assertEquals("SPIFFE ID spiffe://example.org/test in X.509 certificate is not accepted", e.getMessage());
        }
    }

    // Certificate URI SANs are matched on the exact lowercase "spiffe://" prefix, unlike SpiffeId.parse, which accepts
    // an uppercase or mixed-case ASCII scheme.
    @ParameterizedTest
    @ValueSource(strings = {"SPIFFE", "Spiffe"})
    void checkTrusted_leafCertificateWithNonLowercaseSchemeInUriSan_throwsCertificateException(String scheme) throws Exception {
        PeerChain peerChain = createPeerChain((subject, issuerSubject, spiffeId, issuer) ->
                createCertificate(subject, issuerSubject, spiffeId.replace("spiffe://", scheme + "://"), issuer, false));

        assertPeerChainRejected(
                peerChain,
                "Certificate does not contain SPIFFE ID in the URI SAN"
        );
    }

    @Test
    void checkTrusted_leafCertificateWithCaTrue_throwsCertificateException() throws Exception {
        PeerChain peerChain = createPeerChain((subject, issuerSubject, spiffeId, issuer) ->
                createCertificate(subject, issuerSubject, spiffeId, issuer, true));

        assertPeerChainRejected(
                peerChain,
                "Leaf certificate must not have CA flag set to true"
        );
    }

    @Test
    void checkTrusted_leafCertificateWithoutDigitalSignature_throwsCertificateException() throws Exception {
        PeerChain peerChain = createPeerChain((subject, issuerSubject, spiffeId, issuer) ->
                createCertificateWithoutKeyUsage(subject, issuerSubject, spiffeId, issuer, false));

        assertPeerChainRejected(
                peerChain,
                "Leaf certificate must have 'digitalSignature' as key usage"
        );
    }

    @Test
    void checkTrusted_leafCertificateWithKeyCertSign_throwsCertificateException() throws Exception {
        PeerChain peerChain = createPeerChain((subject, issuerSubject, spiffeId, issuer) ->
                createCertificateWithKeyUsage(subject, issuerSubject, spiffeId, issuer, true, true, false));

        assertPeerChainRejected(
                peerChain,
                "Leaf certificate must not have 'keyCertSign' as key usage"
        );
    }

    @Test
    void checkTrusted_leafCertificateWithCrlSign_throwsCertificateException() throws Exception {
        PeerChain peerChain = createPeerChain((subject, issuerSubject, spiffeId, issuer) ->
                createCertificateWithKeyUsage(subject, issuerSubject, spiffeId, issuer, true, false, true));

        assertPeerChainRejected(
                peerChain,
                "Leaf certificate must not have 'cRLSign' as key usage"
        );
    }

    @Test
    void checkTrusted_leafCertificateWithAdditionalNonSpiffeUriSan_throwsCertificateException() throws Exception {
        PeerChain peerChain = createPeerChain((subject, issuerSubject, spiffeId, issuer) ->
                createCertificateWithUriSans(
                        subject,
                        issuerSubject,
                        Arrays.asList(spiffeId, "https://example.org/workload"),
                        issuer,
                        false
                ));

        assertPeerChainRejected(
                peerChain,
                "Leaf certificate must contain exactly one URI SAN"
        );
    }

    @Test
    void checkTrusted_leafCertificateWithRootPathSpiffeId_acceptAnySpiffeId_throwsCertificateException() throws Exception {
        PeerChain peerChain = createPeerChain((subject, issuerSubject, spiffeId, issuer) ->
                createCertificate(subject, issuerSubject, "spiffe://example.org", issuer, false));
        when(bundleSource.getBundleForTrustDomain(peerChain.trustDomain)).thenReturn(peerChain.bundle);

        spiffeTrustManager = new SpiffeTrustManager(bundleSource);

        CertificateException clientException = assertThrows(
                CertificateException.class,
                () -> spiffeTrustManager.checkClientTrusted(peerChain.chain, "")
        );
        assertEquals("Leaf certificate SPIFFE ID must have a non-root path", clientException.getMessage());

        CertificateException serverException = assertThrows(
                CertificateException.class,
                () -> spiffeTrustManager.checkServerTrusted(peerChain.chain, "")
        );
        assertEquals("Leaf certificate SPIFFE ID must have a non-root path", serverException.getMessage());
    }

    @Test
    void checkServerTrusted_verifierResult_ThrowCertificateException() throws BundleNotFoundException {
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleKnown);
        final SpiffeId expected = SpiffeId.parse("spiffe://example.org/test");
        final AtomicBoolean verifyResult = new AtomicBoolean(true);
        final SpiffeIdVerifier verifier = (spiffeId, chain) -> {
            assertEquals(expected, spiffeId);
            try {
                assertEquals(expected, CertificateUtils.getSpiffeId(chain[0]));
            } catch (CertificateException e) {
                fail(e);
            }
            if (!verifyResult.get()) {
                throw new SpiffeVerificationException("Stub failure.");
            }
        };

        SpiffeTrustManager spiffeTrustManager = new SpiffeTrustManager(bundleSource, verifier);
        try {
            spiffeTrustManager.checkServerTrusted(chain, "");
        } catch (CertificateException e) {
            fail(e);
        }

        verifyResult.set(false);
        try {
            spiffeTrustManager.checkServerTrusted(chain, "");
            fail("CertificateException was expected");
        } catch (CertificateException e) {
            assertEquals("Stub failure.", e.getMessage());
        }
    }

    @Test
    void checkServerTrusted_untrustedChain_verifierNotInvoked() throws BundleNotFoundException {
        when(bundleSource.getBundleForTrustDomain(TrustDomain.parse("example.org"))).thenReturn(bundleUnknown);
        final AtomicBoolean verifierInvoked = new AtomicBoolean(false);
        final SpiffeIdVerifier verifier = (spiffeId, verifiedChain) -> verifierInvoked.set(true);

        SpiffeTrustManager spiffeTrustManager = new SpiffeTrustManager(bundleSource, verifier);
        try {
            spiffeTrustManager.checkServerTrusted(chain, "");
            fail("CertificateException was expected");
        } catch (CertificateException e) {
            assertEquals("Cert chain cannot be verified", e.getMessage());
        }
        assertFalse(verifierInvoked.get(), "verifier must not be invoked when the chain cannot be verified");
    }

    @Test
    void getAcceptedIssuers() {
        X509Certificate[] acceptedIssuers = spiffeTrustManager.getAcceptedIssuers();
        assertEquals(0, acceptedIssuers.length);
    }

    private PeerChain createPeerChain(LeafCertificateFactory leafCertificateFactory) throws Exception {
        final String subject = "C = US, O = SPIRE";
        final String issuerSubject = "C = US, O = SPIFFE";

        final TrustDomain trustDomain = TrustDomain.parse("spiffe://example.org");
        final SpiffeId spiffeIdRoot = trustDomain.newSpiffeId();
        final SpiffeId spiffeIdHost1 = SpiffeId.fromSegments(trustDomain, "host1");
        final SpiffeId spiffeIdHost2 = SpiffeId.fromSegments(trustDomain, "host2");
        final SpiffeId spiffeIdTest = SpiffeId.fromSegments(trustDomain, "test");

        final CertAndKeyPair rootCa = createRootCA(issuerSubject, spiffeIdRoot.toString());
        final CertAndKeyPair intermediate1 = createCertificate(subject, issuerSubject, spiffeIdHost1.toString(), rootCa, true);
        final CertAndKeyPair intermediate2 = createCertificate(subject, subject, spiffeIdHost2.toString(), intermediate1, true);
        final CertAndKeyPair leaf = leafCertificateFactory.create(
                subject,
                subject,
                spiffeIdTest.toString(),
                intermediate2
        );

        X509Certificate[] chain = new X509Certificate[]{
                leaf.getCertificate(),
                intermediate2.getCertificate(),
                intermediate1.getCertificate()
        };
        X509Bundle bundle = X509Bundle.parse(trustDomain, rootCa.getCertificate().getEncoded());
        return new PeerChain(trustDomain, spiffeIdTest, chain, bundle);
    }

    private void assertPeerChainRejected(PeerChain peerChain, String expectedError) throws BundleNotFoundException {
        acceptedSpiffeIds = Collections.singleton(peerChain.spiffeId);
        when(bundleSource.getBundleForTrustDomain(peerChain.trustDomain)).thenReturn(peerChain.bundle);

        CertificateException clientException = assertThrows(
                CertificateException.class,
                () -> spiffeTrustManager.checkClientTrusted(peerChain.chain, "")
        );
        assertEquals(expectedError, clientException.getMessage());

        CertificateException serverException = assertThrows(
                CertificateException.class,
                () -> spiffeTrustManager.checkServerTrusted(peerChain.chain, "")
        );
        assertEquals(expectedError, serverException.getMessage());
    }

    private interface LeafCertificateFactory {
        CertAndKeyPair create(String subject, String issuerSubject, String spiffeId, CertAndKeyPair issuer)
                throws Exception;
    }

    private static class PeerChain {
        TrustDomain trustDomain;
        SpiffeId spiffeId;
        X509Certificate[] chain;
        X509Bundle bundle;

        PeerChain(TrustDomain trustDomain, SpiffeId spiffeId, X509Certificate[] chain, X509Bundle bundle) {
            this.trustDomain = trustDomain;
            this.spiffeId = spiffeId;
            this.chain = chain;
            this.bundle = bundle;
        }
    }

    private SSLEngine getSslEngineStub() {
        return new SSLEngine() {
            @Override
            public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) throws SSLException {
                return null;
            }

            @Override
            public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) throws SSLException {
                return null;
            }

            @Override
            public Runnable getDelegatedTask() {
                return null;
            }

            @Override
            public void closeInbound() throws SSLException {

            }

            @Override
            public boolean isInboundDone() {
                return false;
            }

            @Override
            public void closeOutbound() {

            }

            @Override
            public boolean isOutboundDone() {
                return false;
            }

            @Override
            public String[] getSupportedCipherSuites() {
                return new String[0];
            }

            @Override
            public String[] getEnabledCipherSuites() {
                return new String[0];
            }

            @Override
            public void setEnabledCipherSuites(String[] suites) {

            }

            @Override
            public String[] getSupportedProtocols() {
                return new String[0];
            }

            @Override
            public String[] getEnabledProtocols() {
                return new String[0];
            }

            @Override
            public void setEnabledProtocols(String[] protocols) {

            }

            @Override
            public SSLSession getSession() {
                return null;
            }

            @Override
            public void beginHandshake() throws SSLException {

            }

            @Override
            public SSLEngineResult.HandshakeStatus getHandshakeStatus() {
                return null;
            }

            @Override
            public void setUseClientMode(boolean mode) {

            }

            @Override
            public boolean getUseClientMode() {
                return false;
            }

            @Override
            public void setNeedClientAuth(boolean need) {

            }

            @Override
            public boolean getNeedClientAuth() {
                return false;
            }

            @Override
            public void setWantClientAuth(boolean want) {

            }

            @Override
            public boolean getWantClientAuth() {
                return false;
            }

            @Override
            public void setEnableSessionCreation(boolean flag) {

            }

            @Override
            public boolean getEnableSessionCreation() {
                return false;
            }
        };
    }
}
