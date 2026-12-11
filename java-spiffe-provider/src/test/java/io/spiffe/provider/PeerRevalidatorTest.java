package io.spiffe.provider;

import io.spiffe.provider.TlsSessionResumptionTest.Authority;
import io.spiffe.provider.TlsSessionResumptionTest.Peer;
import io.spiffe.svid.x509svid.X509Svid;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.X509TrustManager;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests {@link PeerRevalidator} with the SPIFFE trust manager, without a TLS connection and without waiting for a
 * certificate to expire: a leaf whose validity has already ended is issued directly.
 */
class PeerRevalidatorTest {

    private static Authority authority;

    @BeforeAll
    static void createAuthority() throws Exception {
        authority = new Authority();
    }

    private static PeerRevalidator revalidator(Peer source) {
        return new PeerRevalidator(new SpiffeTrustManager(source, SpiffeIdVerifier.acceptAny()));
    }

    private static SSLSession sessionWith(X509Svid peer) throws Exception {
        SSLSession session = mock(SSLSession.class);
        when(session.getPeerCertificates()).thenReturn(peer.getChainArray());
        return session;
    }

    private static Peer peer(Instant notAfter) throws Exception {
        return new Peer(authority, authority.issueSvid("peer", notAfter));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aLeafThatHasExpired_isRejectedAndTheSessionInvalidated(boolean clientMode) throws Exception {
        Peer self = peer(Instant.now().plus(1, ChronoUnit.HOURS));
        X509Svid expired = authority.issueSvid("expired", Instant.now().minus(1, ChronoUnit.MINUTES));
        SSLSession session = sessionWith(expired);

        SSLHandshakeException rejection =
                assertThrows(SSLHandshakeException.class, () -> revalidator(self).validate(session, clientMode, true));

        assertTrue(rejection.getCause() instanceof CertificateException, () -> "cause: " + rejection.getCause());
        verify(session).invalidate();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aLeafThatIsValid_isAccepted(boolean clientMode) throws Exception {
        Peer self = peer(Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = sessionWith(authority.issueSvid("valid", Instant.now().plus(1, ChronoUnit.HOURS)));

        assertDoesNotThrow(() -> revalidator(self).validate(session, clientMode, true));

        verify(session, never()).invalidate();
    }

    @Test
    void anAnonymousClient_isAcceptedOnlyWhenClientAuthenticationIsNotRequired() throws Exception {
        Peer self = peer(Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = mock(SSLSession.class);
        SSLPeerUnverifiedException anonymous = new SSLPeerUnverifiedException("no certificates");
        when(session.getPeerCertificates()).thenThrow(anonymous);

        assertDoesNotThrow(() -> revalidator(self).validate(session, false, false));
        SSLHandshakeException required =
                assertThrows(SSLHandshakeException.class, () -> revalidator(self).validate(session, false, true));
        SSLHandshakeException server =
                assertThrows(SSLHandshakeException.class, () -> revalidator(self).validate(session, true, false));

        assertSame(anonymous, required.getCause());
        assertSame(anonymous, server.getCause());
    }

    @Test
    void aChainThatIsNotX509_isRejected() throws Exception {
        Peer self = peer(Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = mock(SSLSession.class);
        when(session.getPeerCertificates()).thenReturn(new java.security.cert.Certificate[]{
                mock(java.security.cert.Certificate.class)});

        assertThrows(SSLHandshakeException.class, () -> revalidator(self).validate(session, true, true));
        verify(session).invalidate();
    }

    @Test
    void aFailureToInvalidateTheSession_doesNotReplaceTheRejection() throws Exception {
        Peer self = peer(Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = sessionWith(authority.issueSvid("expired", Instant.now().minus(1, ChronoUnit.MINUTES)));
        IllegalStateException failure = new IllegalStateException("invalidate");
        org.mockito.Mockito.doThrow(failure).when(session).invalidate();

        SSLHandshakeException rejection =
                assertThrows(SSLHandshakeException.class, () -> revalidator(self).validate(session, true, true));

        assertSame(failure, rejection.getSuppressed()[0]);
    }

    @Test
    void repeatedRejection_keepsTheMessageAndTheOriginalAsItsCause() {
        SSLHandshakeException original = new SSLHandshakeException("rejected");

        SSLHandshakeException repeated = PeerRevalidator.repeatRejection(original);

        assertSame(original, repeated.getCause());
        assertTrue("rejected".equals(repeated.getMessage()));
    }

    // A client drops sessions negotiated with a local certificate other than its current SVID.

    private static SSLSession sessionFrom(X509Svid local) {
        SSLSession session = mock(SSLSession.class);
        when(session.getLocalCertificates()).thenReturn(local == null ? null : local.getChainArray());
        return session;
    }

    private static SSLSessionContext cacheOf(SSLSession... sessions) {
        SSLSessionContext cache = mock(SSLSessionContext.class);
        List<byte[]> ids = new ArrayList<>();
        for (int i = 0; i < sessions.length; i++) {
            byte[] id = {(byte) i};
            ids.add(id);
            when(cache.getSession(id)).thenReturn(sessions[i]);
        }
        when(cache.getIds()).thenAnswer(invocation -> Collections.enumeration(ids));
        return cache;
    }

    private static PeerRevalidator selfHealing(Supplier<X509Certificate> localLeaf, SSLSessionContext cache) {
        return new PeerRevalidator(mock(X509TrustManager.class), localLeaf, cache);
    }

    @Test
    void aSessionWithTheCurrentSvid_isKept() throws Exception {
        X509Svid current = authority.issueSvid("self", Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = sessionFrom(current);
        SSLSessionContext cache = cacheOf(session);

        assertFalse(selfHealing(current::getLeaf, cache).dropIfStale(session));

        verify(session, never()).invalidate();
        verify(cache, never()).getIds();
    }

    @Test
    void aSessionWithAnOlderSvid_isDroppedWithEveryCachedSessionThatHasOne() throws Exception {
        X509Svid old = authority.issueSvid("self", Instant.now().plus(1, ChronoUnit.HOURS));
        X509Svid current = authority.issueSvid("self", Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = sessionFrom(old);
        SSLSession cachedOld = sessionFrom(old);
        SSLSession cachedCurrent = sessionFrom(current);
        SSLSession cachedAnonymous = sessionFrom(null);

        assertTrue(selfHealing(current::getLeaf, cacheOf(cachedOld, cachedCurrent, cachedAnonymous))
                .dropIfStale(session));

        verify(session).invalidate();
        verify(cachedOld).invalidate();
        verify(cachedCurrent, never()).invalidate();
        verify(cachedAnonymous, never()).invalidate();
    }

    // A failure while looking through the client session cache keeps the cached sessions and does not reject the
    // peer: the connection goes on, as it would without the search.
    @Test
    void failureWhileSearchingTheCache_keepsTheCachedSessions_andDoesNotRejectThePeer() throws Exception {
        X509Svid old = authority.issueSvid("self", Instant.now().plus(1, ChronoUnit.HOURS));
        X509Svid current = authority.issueSvid("self", Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = sessionFrom(old);
        SSLSession cachedOld = sessionFrom(old);
        SSLSessionContext cache = mock(SSLSessionContext.class);
        when(cache.getIds()).thenThrow(new IllegalStateException("the cache is not available"));
        when(cache.getSession(any())).thenReturn(cachedOld);

        boolean dropped = assertDoesNotThrow(() -> selfHealing(current::getLeaf, cache).dropIfStale(session));

        assertFalse(dropped);
        verify(cachedOld, never()).invalidate();
    }

    @Test
    void aSessionWithoutALocalCertificate_isKept() throws Exception {
        X509Svid current = authority.issueSvid("self", Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession anonymous = sessionFrom(null);

        assertFalse(selfHealing(current::getLeaf, cacheOf()).dropIfStale(anonymous));

        verify(anonymous, never()).invalidate();
    }

    @Test
    void withoutACurrentSvid_sessionsAreKept() throws Exception {
        X509Svid old = authority.issueSvid("self", Instant.now().plus(1, ChronoUnit.HOURS));
        SSLSession session = sessionFrom(old);

        assertFalse(selfHealing(() -> null, cacheOf()).dropIfStale(session));
        assertFalse(selfHealing(() -> {
            throw new IllegalStateException("no SVID");
        }, cacheOf()).dropIfStale(session));
        assertFalse(revalidator(peer(Instant.now().plus(1, ChronoUnit.HOURS))).dropIfStale(session));

        verify(session, never()).invalidate();
    }
}
