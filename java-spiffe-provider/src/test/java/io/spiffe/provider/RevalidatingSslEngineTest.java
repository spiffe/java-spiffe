package io.spiffe.provider;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.X509TrustManager;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests {@link RevalidatingSslEngine} against a scripted delegate, so that the order of events is chosen by the test
 * and does not depend on what a JDK happens to do.
 */
class RevalidatingSslEngineTest {

    private static final int WAIT_MILLIS = 10_000;
    private static final int PENDING_MILLIS = 300;
    private static final int SIZE = 100;

    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final Checker checker = new Checker();
    private final SSLSession session = mock(SSLSession.class);
    private final SSLEngine delegate = mock(SSLEngine.class);
    private final RevalidatingSslEngine engine;

    RevalidatingSslEngineTest() throws Exception {
        configure(session);
        when(delegate.getSession()).thenReturn(session);
        when(delegate.getUseClientMode()).thenReturn(true);
        engine = new RevalidatingSslEngine(delegate, new PeerRevalidator(checker));
    }

    @AfterEach
    void shutDown() {
        checker.release.countDown();
        executor.shutdownNow();
    }

    // Decides each check, and can hold one of them until the test releases it.
    private static final class Checker implements X509TrustManager {
        final AtomicInteger checks = new AtomicInteger();
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        volatile boolean hold;
        volatile boolean reject;

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            checks.incrementAndGet();
            if (hold) {
                entered.countDown();
                try {
                    if (!release.await(WAIT_MILLIS, TimeUnit.MILLISECONDS)) {
                        throw new CertificateException("the test did not release the check");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new CertificateException(e);
                }
            }
            if (reject) {
                throw new CertificateException("rejected");
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            checkServerTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    private static SSLSession configure(SSLSession session) throws Exception {
        X509Certificate certificate = mock(X509Certificate.class);
        when(session.getPeerCertificates()).thenReturn(new X509Certificate[]{certificate});
        when(session.getPacketBufferSize()).thenReturn(SIZE);
        when(session.getApplicationBufferSize()).thenReturn(SIZE);
        when(session.isValid()).thenReturn(true);
        return session;
    }

    // A later handshake, such as a TLS 1.2 renegotiation, that establishes a new session.
    private void laterHandshakeInstallsANewSession() throws Exception {
        SSLSession renegotiated = configure(mock(SSLSession.class));
        when(delegate.getSession()).thenReturn(renegotiated);
    }

    private static SSLEngineResult result(HandshakeStatus status, int consumed, int produced) {
        return new SSLEngineResult(Status.OK, status, consumed, produced);
    }

    // The delegate unwraps one byte of application data per call, and reports the given status.
    private void unwrapProducesData(HandshakeStatus status) throws SSLException {
        when(delegate.unwrap(any(ByteBuffer.class), any(ByteBuffer[].class), anyInt(), anyInt()))
                .thenAnswer(invocation -> {
                    ByteBuffer[] destinations = invocation.getArgument(1);
                    destinations[invocation.getArgument(2)].put((byte) 7);
                    return result(status, 0, 1);
                });
    }

    // The delegate wraps what it is given, one byte per call, and consumes nothing from an empty array.
    private void wrapConsumesData(HandshakeStatus status) throws SSLException {
        when(delegate.wrap(any(ByteBuffer[].class), anyInt(), anyInt(), any(ByteBuffer.class)))
                .thenAnswer(invocation -> {
                    ByteBuffer[] sources = invocation.getArgument(0);
                    ByteBuffer destination = invocation.getArgument(3);
                    ByteBuffer source = sources[invocation.getArgument(1)];
                    if (!source.hasRemaining()) {
                        return result(status, 0, 0);
                    }
                    destination.put(source.get());
                    return result(status, 1, 1);
                });
    }

    private SSLEngineResult unwrapOne(ByteBuffer destination) throws SSLException {
        return engine.unwrap(ByteBuffer.allocate(1), destination);
    }

    private SSLEngineResult wrapOne(ByteBuffer destination) throws SSLException {
        return engine.wrap(ByteBuffer.wrap(new byte[]{1}), destination);
    }

    private void assertStillPending(Future<?> future) {
        assertThrows(TimeoutException.class, () -> future.get(PENDING_MILLIS, TimeUnit.MILLISECONDS),
                "returned while a check was pending");
    }

    // A TLS 1.3 KeyUpdate or NewSessionTicket makes the delegate report FINISHED, but keeps the checked session.
    @Test
    void laterFinishedWithTheSameSession_isNotCheckedAgain() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        wrapConsumesData(HandshakeStatus.NOT_HANDSHAKING);
        unwrapOne(ByteBuffer.allocate(8));
        assertEquals(1, checker.checks.get());
        checker.reject = true;

        unwrapProducesData(HandshakeStatus.FINISHED);
        wrapConsumesData(HandshakeStatus.FINISHED);
        ByteBuffer destination = ByteBuffer.allocate(8);
        assertEquals(1, unwrapOne(destination).bytesProduced());
        assertEquals(1, wrapOne(ByteBuffer.allocate(8)).bytesConsumed());

        assertEquals(1, checker.checks.get());
        assertEquals(7, destination.get(0));
        assertSame(session, engine.getSession());
    }

    // After a first successful check, a later FINISHED with a new session is checked while the other direction is
    // called.
    @Test
    void recheckAfterFinished_holdsBackWrapAndRejectionStopsIt() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        wrapConsumesData(HandshakeStatus.NOT_HANDSHAKING);
        unwrapOne(ByteBuffer.allocate(8));
        assertEquals(1, checker.checks.get());

        // A later handshake completes on the next unwrap.
        laterHandshakeInstallsANewSession();
        when(delegate.unwrap(any(ByteBuffer.class), any(ByteBuffer[].class), anyInt(), anyInt()))
                .thenReturn(result(HandshakeStatus.FINISHED, 1, 0));
        checker.hold = true;
        checker.reject = true;
        Future<?> finishing = executor.submit(() -> unwrapOne(ByteBuffer.allocate(8)));
        assertTrue(checker.entered.await(WAIT_MILLIS, TimeUnit.MILLISECONDS));

        ByteBuffer output = ByteBuffer.allocate(8);
        Future<SSLEngineResult> concurrent = executor.submit(() -> wrapOne(output));
        assertStillPending(concurrent);

        checker.release.countDown();
        assertTrue(assertThrows(java.util.concurrent.ExecutionException.class, finishing::get).getCause()
                instanceof SSLHandshakeException);
        SSLEngineResult afterRejection = concurrent.get(WAIT_MILLIS, TimeUnit.MILLISECONDS);
        assertEquals(0, afterRejection.bytesConsumed(), "application data was accepted");
        assertEquals(0, output.position());
        verify(delegate, atLeastOnce()).closeOutbound();
    }

    @Test
    void recheckAfterFinished_holdsBackUnwrapAndRejectionClearsItsBuffer() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        wrapConsumesData(HandshakeStatus.NOT_HANDSHAKING);
        unwrapOne(ByteBuffer.allocate(8));
        assertEquals(1, checker.checks.get());

        // A TLS 1.2 renegotiation completes on the next wrap.
        laterHandshakeInstallsANewSession();
        when(delegate.wrap(any(ByteBuffer[].class), anyInt(), anyInt(), any(ByteBuffer.class)))
                .thenReturn(result(HandshakeStatus.FINISHED, 0, 5));
        checker.hold = true;
        checker.reject = true;
        Future<?> finishing = executor.submit(() -> wrapOne(ByteBuffer.allocate(8)));
        assertTrue(checker.entered.await(WAIT_MILLIS, TimeUnit.MILLISECONDS));

        ByteBuffer destination = ByteBuffer.allocate(8);
        Future<SSLEngineResult> concurrent = executor.submit(() -> unwrapOne(destination));
        assertStillPending(concurrent);

        checker.release.countDown();
        assertTrue(assertThrows(java.util.concurrent.ExecutionException.class, finishing::get).getCause()
                instanceof SSLHandshakeException);
        assertTrue(assertThrows(java.util.concurrent.ExecutionException.class, concurrent::get).getCause()
                instanceof SSLHandshakeException);
        assertEquals(0, destination.position());
        assertArrayEquals(new byte[8], destination.array(), "rejected data was left in the buffer");
    }

    @Test
    void recheckAfterFinished_whichSucceedsLetsTheOtherDirectionContinue() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        wrapConsumesData(HandshakeStatus.NOT_HANDSHAKING);
        unwrapOne(ByteBuffer.allocate(8));
        laterHandshakeInstallsANewSession();
        when(delegate.unwrap(any(ByteBuffer.class), any(ByteBuffer[].class), anyInt(), anyInt()))
                .thenReturn(result(HandshakeStatus.FINISHED, 1, 0));
        checker.hold = true;
        Future<?> finishing = executor.submit(() -> unwrapOne(ByteBuffer.allocate(8)));
        assertTrue(checker.entered.await(WAIT_MILLIS, TimeUnit.MILLISECONDS));
        Future<SSLEngineResult> concurrent = executor.submit(() -> wrapOne(ByteBuffer.allocate(8)));
        assertStillPending(concurrent);

        checker.release.countDown();

        finishing.get(WAIT_MILLIS, TimeUnit.MILLISECONDS);
        assertEquals(1, concurrent.get(WAIT_MILLIS, TimeUnit.MILLISECONDS).bytesConsumed());
        assertEquals(2, checker.checks.get());
    }

    // A provider may release application data before it reports FINISHED. The engine must still check first.
    @Test
    void dataBeforeFinished_isCheckedBeforeItIsReturned() throws Exception {
        unwrapProducesData(HandshakeStatus.NEED_WRAP);
        wrapConsumesData(HandshakeStatus.NEED_UNWRAP);
        ByteBuffer destination = ByteBuffer.allocate(8);

        SSLEngineResult first = unwrapOne(destination);
        SSLEngineResult second = unwrapOne(destination);
        SSLEngineResult wrapped = wrapOne(ByteBuffer.allocate(8));

        assertEquals(1, first.bytesProduced());
        assertEquals(1, second.bytesProduced());
        assertEquals(1, wrapped.bytesConsumed());
        assertEquals(1, checker.checks.get(), "checked once, before the first data");
    }

    @Test
    void dataBeforeFinished_isRejectedAndNotDelivered() throws Exception {
        unwrapProducesData(HandshakeStatus.NEED_WRAP);
        checker.reject = true;
        ByteBuffer destination = ByteBuffer.allocate(8);

        assertThrows(SSLHandshakeException.class, () -> unwrapOne(destination));

        assertEquals(0, destination.position());
        assertArrayEquals(new byte[8], destination.array());
    }

    @Test
    void outboundDataBeforeFinished_isRejectedAndNotReturned() throws Exception {
        wrapConsumesData(HandshakeStatus.NEED_UNWRAP);
        checker.reject = true;
        ByteBuffer destination = ByteBuffer.allocate(8);

        assertThrows(SSLHandshakeException.class, () -> wrapOne(destination));

        assertEquals(0, destination.position());
        assertArrayEquals(new byte[8], destination.array());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void peerCheck_onlyExposesAnUnverifiedSessionViewUntilItFinishes(boolean reject) throws Exception {
        unwrapProducesData(HandshakeStatus.FINISHED);
        when(delegate.getHandshakeSession()).thenReturn(session);
        when(session.getSessionContext()).thenReturn(mock(SSLSessionContext.class));
        when(session.getId()).thenReturn(new byte[]{1});
        when(session.getValue("bound")).thenReturn(session);
        when(session.getValueNames()).thenReturn(new String[]{"bound"});
        checker.hold = true;
        checker.reject = reject;
        Future<?> unwrapping = executor.submit(() -> unwrapOne(ByteBuffer.allocate(8)));
        assertTrue(checker.entered.await(WAIT_MILLIS, TimeUnit.MILLISECONDS));

        SSLSession pending = executor.submit(engine::getSession).get(WAIT_MILLIS, TimeUnit.MILLISECONDS);
        assertThrows(SSLPeerUnverifiedException.class, pending::getPeerCertificates);
        assertThrows(SSLPeerUnverifiedException.class, pending::getPeerPrincipal);
        assertNull(pending.getSessionContext());
        assertEquals(0, pending.getId().length);
        assertNull(pending.getValue("bound"));
        assertEquals(0, pending.getValueNames().length);
        assertThrows(IllegalStateException.class, () -> pending.putValue("bound", new Object()));
        assertThrows(IllegalStateException.class, () -> pending.removeValue("bound"));
        assertEquals(SIZE, pending.getPacketBufferSize());
        assertEquals(SIZE, pending.getApplicationBufferSize());
        assertNull(executor.submit(engine::getHandshakeSession).get(WAIT_MILLIS, TimeUnit.MILLISECONDS));

        checker.release.countDown();
        if (reject) {
            ExecutionException failure = assertThrows(ExecutionException.class,
                    () -> unwrapping.get(WAIT_MILLIS, TimeUnit.MILLISECONDS));
            assertTrue(failure.getCause() instanceof SSLHandshakeException);
            assertThrows(SSLPeerUnverifiedException.class, engine.getSession()::getPeerCertificates);
        } else {
            unwrapping.get(WAIT_MILLIS, TimeUnit.MILLISECONDS);
            assertSame(session, engine.getSession());
        }
        assertThrows(SSLPeerUnverifiedException.class, pending::getPeerCertificates);
    }

    private SSLSession sessionWithPeer() throws Exception {
        SSLSession other = mock(SSLSession.class);
        when(other.getPeerCertificates()).thenReturn(new X509Certificate[]{mock(X509Certificate.class)});
        when(other.getPacketBufferSize()).thenReturn(SIZE);
        when(other.getApplicationBufferSize()).thenReturn(SIZE);
        when(other.isValid()).thenReturn(true);
        return other;
    }

    // The delegate installs the session inside unwrap, then holds the call until the test releases it.
    private void unwrapInstallsThenWaits(SSLSession next, CountDownLatch installed, CountDownLatch proceed)
            throws SSLException {
        when(delegate.unwrap(any(ByteBuffer.class), any(ByteBuffer[].class), anyInt(), anyInt()))
                .thenAnswer(invocation -> {
                    when(delegate.getSession()).thenReturn(next);
                    installed.countDown();
                    if (!proceed.await(WAIT_MILLIS, TimeUnit.MILLISECONDS)) {
                        throw new SSLException("the test did not release the unwrap");
                    }
                    return result(HandshakeStatus.FINISHED, 0, 0);
                });
    }

    private void assertNoPeerWhileUnwrapIsHeld(SSLSession next) throws Exception {
        CountDownLatch installed = new CountDownLatch(1);
        CountDownLatch proceed = new CountDownLatch(1);
        unwrapInstallsThenWaits(next, installed, proceed);
        Future<?> unwrapping = executor.submit(() -> unwrapOne(ByteBuffer.allocate(8)));
        assertTrue(installed.await(WAIT_MILLIS, TimeUnit.MILLISECONDS));

        SSLSession seen = executor.submit(engine::getSession).get(WAIT_MILLIS, TimeUnit.MILLISECONDS);
        assertThrows(SSLPeerUnverifiedException.class, seen::getPeerCertificates);
        assertThrows(SSLPeerUnverifiedException.class, seen::getPeerPrincipal);
        assertEquals(SIZE, seen.getPacketBufferSize());

        proceed.countDown();
        unwrapping.get(WAIT_MILLIS, TimeUnit.MILLISECONDS);
        assertSame(next, engine.getSession(), "the session is exposed once the check has passed");
    }

    // SunJSSE installs the session inside unwrap, before the engine can mark the check as pending.
    @Test
    void sessionInstalledByTheFirstHandshake_isNotExposedBeforeItIsChecked() throws Exception {
        assertNoPeerWhileUnwrapIsHeld(sessionWithPeer());
        assertEquals(1, checker.checks.get());
    }

    @Test
    void sessionInstalledByALaterFinished_isNotExposedBeforeItIsChecked() throws Exception {
        unwrapProducesData(HandshakeStatus.FINISHED);
        unwrapOne(ByteBuffer.allocate(8));
        assertSame(session, engine.getSession());

        assertNoPeerWhileUnwrapIsHeld(sessionWithPeer());
        assertEquals(2, checker.checks.get());
    }

    @Test
    void rejectedEngine_exposesNoPeerButKeepsTheBufferSizes() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        when(delegate.getHandshakeSession()).thenReturn(session);
        checker.reject = true;
        // Before the first check the peer is withheld, and the buffer sizes are still available.
        SSLSession unchecked = engine.getSession();
        assertThrows(SSLPeerUnverifiedException.class, unchecked::getPeerCertificates);
        assertEquals(SIZE, unchecked.getPacketBufferSize());
        assertThrows(SSLPeerUnverifiedException.class, engine.getHandshakeSession()::getPeerCertificates);

        assertThrows(SSLHandshakeException.class, () -> unwrapOne(ByteBuffer.allocate(8)));

        SSLSession rejected = engine.getSession();
        assertThrows(SSLPeerUnverifiedException.class, rejected::getPeerCertificates);
        assertThrows(SSLPeerUnverifiedException.class, rejected::getPeerPrincipal);
        assertNull(rejected.getLocalCertificates());
        assertFalse(rejected.isValid());
        assertEquals(SIZE, rejected.getPacketBufferSize());
        assertEquals(SIZE, rejected.getApplicationBufferSize());
        assertSame(rejected, engine.getSession());
        assertEquals(rejected, rejected);
        assertEquals(rejected.hashCode(), rejected.hashCode());
        assertFalse(rejected.equals(session));
        assertFalse(session.equals(rejected));
        assertNull(engine.getHandshakeSession());
    }

    @Test
    void rejection_isNotMaskedByFailuresWhileCleaningUp() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        wrapConsumesData(HandshakeStatus.NOT_HANDSHAKING);
        IllegalStateException invalidateFailure = new IllegalStateException("invalidate");
        IllegalStateException closeFailure = new IllegalStateException("close");
        doThrow(invalidateFailure).when(session).invalidate();
        doThrow(closeFailure).when(delegate).closeOutbound();
        checker.reject = true;

        SSLHandshakeException first =
                assertThrows(SSLHandshakeException.class, () -> unwrapOne(ByteBuffer.allocate(8)));

        assertTrue(first.getCause() instanceof CertificateException);
        assertTrue(Arrays.asList(first.getSuppressed()).contains(invalidateFailure));
        assertTrue(Arrays.asList(first.getSuppressed()).contains(closeFailure));
        // Later operations still report the rejection.
        SSLHandshakeException later =
                assertThrows(SSLHandshakeException.class, () -> unwrapOne(ByteBuffer.allocate(8)));
        assertSame(first, later.getCause());
        assertThrows(SSLHandshakeException.class, engine::beginHandshake);
        assertEquals(0, wrapOne(ByteBuffer.allocate(8)).bytesConsumed());
    }

    // An Error while invalidating the rejected session must not keep the rejection from being recorded: every later
    // operation reports the rejection, and no application data passes in either direction.
    @Test
    void rejection_isRecordedEvenIfInvalidatingTheSessionThrowsAnError() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        wrapConsumesData(HandshakeStatus.NOT_HANDSHAKING);
        doThrow(new AssertionError("invalidate")).when(session).invalidate();
        checker.reject = true;

        assertThrows(SSLHandshakeException.class, () -> unwrapOne(ByteBuffer.allocate(8)));

        int checks = checker.checks.get();
        ByteBuffer received = ByteBuffer.allocate(8);
        assertThrows(SSLHandshakeException.class, () -> unwrapOne(received));
        assertEquals(0, received.position(), "application data was returned after the rejection");
        ByteBuffer sent = ByteBuffer.allocate(8);
        wrapOne(sent);
        assertEquals(0, sent.position(), "application data was wrapped after the rejection");
        assertEquals(checks, checker.checks.get(), "the rejection was not recorded: the session was checked again");
    }

    // The view of an unchecked session is a concrete ExtendedSSLSession, not a proxy. A proxy class needs a
    // class loader, which a SecurityManager can deny, and callers that expect an ExtendedSSLSession, for example to
    // read the requested server names, did not get one.
    @Test
    @SuppressWarnings({"deprecation", "removal"})
    void sessionBeforeTheCheck_isOneExtendedSessionView_thatKeepsTheServerNamesButNotThePeer() throws Exception {
        ExtendedSSLSession extended = mock(ExtendedSSLSession.class);
        configure(extended);
        List<SNIServerName> names = Collections.singletonList(new SNIHostName("example.org"));
        when(extended.getRequestedServerNames()).thenReturn(names);
        when(delegate.getSession()).thenReturn(extended);

        SSLSession view = engine.getSession();

        assertFalse(Proxy.isProxyClass(view.getClass()), view.getClass().getName());
        assertTrue(view instanceof ExtendedSSLSession);
        assertSame(view, engine.getSession(), "one view while the session is the same");
        assertEquals(names, ((ExtendedSSLSession) view).getRequestedServerNames());
        assertEquals(SIZE, view.getPacketBufferSize());
        assertThrows(SSLPeerUnverifiedException.class, view::getPeerCertificates);
        // The deprecated chain is the peer's identity too. SunJSSE implements it on JDK 8.
        assertThrows(SSLPeerUnverifiedException.class, view::getPeerCertificateChain);
        assertThrows(SSLPeerUnverifiedException.class, view::getPeerPrincipal);
        assertNull(view.getSessionContext());
        assertFalse(view.isValid());

        // A caller that invalidates the session, for example to force a full handshake next time, still can.
        view.invalidate();
        verify(extended).invalidate();
    }

    // A session is checked only after its handshake. During a resumed handshake the handshake session carries the
    // cached peer, which may no longer be accepted, so the peer is withheld as from getSession().
    @Test
    void handshakeSession_withholdsThePeer_butKeepsTheServerNames() throws Exception {
        ExtendedSSLSession handshake = mock(ExtendedSSLSession.class);
        configure(handshake);
        List<SNIServerName> names = Collections.singletonList(new SNIHostName("example.org"));
        when(handshake.getRequestedServerNames()).thenReturn(names);
        when(delegate.getHandshakeSession()).thenReturn(handshake);

        SSLSession view = engine.getHandshakeSession();

        assertThrows(SSLPeerUnverifiedException.class, view::getPeerCertificates);
        assertEquals(names, ((ExtendedSSLSession) view).getRequestedServerNames());
        assertEquals(SIZE, view.getPacketBufferSize());
        assertSame(view, engine.getHandshakeSession(), "one view while the session is the same");

        when(delegate.getHandshakeSession()).thenReturn(null);
        assertNull(engine.getHandshakeSession(), "no handshake in progress");
    }

    // A server rejection makes the delegate send a fatal alert by giving it a record that it cannot authenticate.
    // A delegate that does not fail on that record is closed all the same.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void serverRejection_givesTheDelegateAnInvalidRecord_andClosesItWhateverItDoes(boolean delegateThrows)
            throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        when(delegate.getNeedClientAuth()).thenReturn(true);
        unwrapProducesData(HandshakeStatus.FINISHED);
        IllegalStateException unexpected = new IllegalStateException("unexpected");
        if (delegateThrows) {
            when(delegate.unwrap(any(ByteBuffer.class), any(ByteBuffer.class))).thenThrow(unexpected);
        }
        checker.reject = true;

        SSLHandshakeException rejection =
                assertThrows(SSLHandshakeException.class, () -> unwrapOne(ByteBuffer.allocate(8)));

        ArgumentCaptor<ByteBuffer> record = ArgumentCaptor.forClass(ByteBuffer.class);
        verify(delegate).unwrap(record.capture(), any(ByteBuffer.class));
        assertEquals(23, record.getValue().get(0), "an application_data record");
        verify(delegate, atLeastOnce()).closeOutbound();
        assertEquals(delegateThrows, Arrays.asList(rejection.getSuppressed()).contains(unexpected));
    }

    @Test
    void clientRejection_givesTheDelegateNoInvalidRecord() throws Exception {
        unwrapProducesData(HandshakeStatus.FINISHED);
        checker.reject = true;

        assertThrows(SSLHandshakeException.class, () -> unwrapOne(ByteBuffer.allocate(8)));

        verify(delegate, never()).unwrap(any(ByteBuffer.class), any(ByteBuffer.class));
        verify(delegate, atLeastOnce()).closeOutbound();
    }

    // Stands in for the delegate: it keeps what it is given, and reading it takes a lock that the callback thread
    // holds, as JSSE holds its own lock while it calls the selector.
    private final java.util.concurrent.locks.ReentrantLock providerLock = new java.util.concurrent.locks.ReentrantLock();
    private final java.util.concurrent.atomic.AtomicReference<BiFunction<SSLEngine, List<String>, String>> installed =
            new java.util.concurrent.atomic.AtomicReference<>();

    private void delegateKeepsTheSelector(java.util.concurrent.CountDownLatch insideGetter) {
        doAnswer(invocation -> {
            installed.set(invocation.getArgument(0));
            return null;
        }).when(delegate).setHandshakeApplicationProtocolSelector(any());
        when(delegate.getHandshakeApplicationProtocolSelector()).thenAnswer(invocation -> {
            if (insideGetter != null) {
                insideGetter.countDown();
            }
            // Interruptible, so that a test that fails by deadlock can still stop its threads.
            providerLock.lockInterruptibly();
            try {
                return installed.get();
            } finally {
                providerLock.unlock();
            }
        });
    }

    @Test
    void protocolSelector_isPublishedOnlyAfterTheDelegateAcceptsIt() {
        delegateKeepsTheSelector(null);
        BiFunction<SSLEngine, List<String>, String> first = (s, protocols) -> "first";
        BiFunction<SSLEngine, List<String>, String> second = (s, protocols) -> "second";
        engine.setHandshakeApplicationProtocolSelector(first);
        doThrow(new UnsupportedOperationException()).when(delegate).setHandshakeApplicationProtocolSelector(any());

        assertThrows(UnsupportedOperationException.class, () -> engine.setHandshakeApplicationProtocolSelector(second));

        assertSame(first, engine.getHandshakeApplicationProtocolSelector());
    }

    @Test
    void protocolSelector_receivesTheWrapper_andTheGetterReportsUnsupportedProviders() {
        delegateKeepsTheSelector(null);
        List<SSLEngine> received = new java.util.ArrayList<>();
        engine.setHandshakeApplicationProtocolSelector((s, protocols) -> {
            received.add(s);
            return "h2";
        });

        assertEquals("h2", installed.get().apply(delegate, Arrays.asList("h2")));
        assertSame(engine, received.get(0));

        when(delegate.getHandshakeApplicationProtocolSelector()).thenThrow(new UnsupportedOperationException());
        assertThrows(UnsupportedOperationException.class, engine::getHandshakeApplicationProtocolSelector);
    }

    // JSSE calls the selector while it holds its lock, and the selector may read the selector. With a lock of the
    // wrapper's own, that and a concurrent getter call wait for each other.
    @Test
    void protocolSelector_getterCalledByTheCallbackDoesNotDeadlockWithAConcurrentGetter() throws Exception {
        java.util.concurrent.CountDownLatch otherInsideGetter = new java.util.concurrent.CountDownLatch(1);
        delegateKeepsTheSelector(otherInsideGetter);
        BiFunction<SSLEngine, List<String>, String> selector = (s, protocols) -> "h2";
        engine.setHandshakeApplicationProtocolSelector(selector);
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(2);
        try {
            java.util.concurrent.CountDownLatch callbackHoldsLock = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.Future<?> callback = pool.submit(() -> {
                providerLock.lock();
                try {
                    callbackHoldsLock.countDown();
                    assertTrue(otherInsideGetter.await(10, java.util.concurrent.TimeUnit.SECONDS));
                    assertSame(selector, engine.getHandshakeApplicationProtocolSelector());
                } finally {
                    providerLock.unlock();
                }
                return null;
            });
            assertTrue(callbackHoldsLock.await(10, java.util.concurrent.TimeUnit.SECONDS));
            java.util.concurrent.Future<?> other = pool.submit(() -> engine.getHandshakeApplicationProtocolSelector());

            callback.get(5, java.util.concurrent.TimeUnit.SECONDS);
            other.get(5, java.util.concurrent.TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
            assertTrue(pool.awaitTermination(10, java.util.concurrent.TimeUnit.SECONDS), "threads are still blocked");
        }
    }

    // The argument contract of SSLEngine is the one a provider engine has, checked before any buffer is touched.
    @Test
    void invalidArguments_failLikeAnUnwrappedEngine() throws Exception {
        SSLEngine raw = SSLContext.getDefault().createSSLEngine();
        raw.setUseClientMode(true);
        RevalidatingSslEngine wrapped = new RevalidatingSslEngine(SSLContext.getDefault().createSSLEngine(),
                new PeerRevalidator(checker));
        wrapped.setUseClientMode(true);
        ByteBuffer one = ByteBuffer.allocate(16);
        ByteBuffer[] withNull = {one, null};
        ByteBuffer[] buffers = {one, one};

        assertSameFailure(() -> raw.wrap((ByteBuffer[]) null, 0, 0, one), () -> wrapped.wrap((ByteBuffer[]) null, 0, 0, one));
        assertSameFailure(() -> raw.wrap(buffers, 0, 2, null), () -> wrapped.wrap(buffers, 0, 2, null));
        assertSameFailure(() -> raw.wrap(withNull, 0, 2, one), () -> wrapped.wrap(withNull, 0, 2, one));
        assertSameFailure(() -> raw.wrap(buffers, -1, 1, one), () -> wrapped.wrap(buffers, -1, 1, one));
        assertSameFailure(() -> raw.wrap(buffers, 0, 3, one), () -> wrapped.wrap(buffers, 0, 3, one));
        assertSameFailure(() -> raw.wrap(buffers, 1, -1, one), () -> wrapped.wrap(buffers, 1, -1, one));
        assertSameFailure(() -> raw.unwrap(null, buffers, 0, 2), () -> wrapped.unwrap(null, buffers, 0, 2));
        assertSameFailure(() -> raw.unwrap(one, (ByteBuffer[]) null, 0, 0), () -> wrapped.unwrap(one, (ByteBuffer[]) null, 0, 0));
        assertSameFailure(() -> raw.unwrap(one, withNull, 0, 2), () -> wrapped.unwrap(one, withNull, 0, 2));
        assertSameFailure(() -> raw.unwrap(one, buffers, -1, 1), () -> wrapped.unwrap(one, buffers, -1, 1));
        assertSameFailure(() -> raw.unwrap(one, buffers, 0, 3), () -> wrapped.unwrap(one, buffers, 0, 3));
    }

    private interface Call {
        void run() throws Exception;
    }

    private static void assertSameFailure(Call raw, Call wrapped) {
        Throwable expected = assertThrows(Throwable.class, raw::run);
        Throwable actual = assertThrows(Throwable.class, wrapped::run);
        assertEquals(expected.getClass(), actual.getClass());
    }

    // Only the selected buffers are looked at: the others may be null, and are not touched on rejection.
    @Test
    void unwrapSnapshotsOnlyTheSelectedBuffers() throws Exception {
        when(delegate.unwrap(any(ByteBuffer.class), any(ByteBuffer[].class), anyInt(), anyInt()))
                .thenAnswer(invocation -> {
                    ByteBuffer[] destinations = invocation.getArgument(1);
                    destinations[1].put((byte) 9);
                    return result(HandshakeStatus.NOT_HANDSHAKING, 0, 1);
                });
        checker.reject = true;
        ByteBuffer outside = ByteBuffer.allocate(4);
        outside.put((byte) 5);
        ByteBuffer selected = ByteBuffer.allocate(4);

        assertThrows(SSLHandshakeException.class,
                () -> engine.unwrap(ByteBuffer.allocate(1), new ByteBuffer[]{null, selected, outside}, 1, 1));

        assertEquals(0, selected.position());
        assertArrayEquals(new byte[4], selected.array());
        assertEquals(1, outside.position());
        assertEquals(5, outside.get(0));
    }

    @Test
    void argumentsAreStillCheckedAfterARejection() throws Exception {
        unwrapProducesData(HandshakeStatus.NOT_HANDSHAKING);
        checker.reject = true;
        assertThrows(SSLHandshakeException.class, () -> unwrapOne(ByteBuffer.allocate(8)));
        assertThrows(IllegalArgumentException.class, () -> engine.wrap((ByteBuffer[]) null, 0, 0, ByteBuffer.allocate(1)));
        verify(delegate, never()).wrap(any(ByteBuffer[].class), anyInt(), anyInt(), any(ByteBuffer.class));
    }
}
