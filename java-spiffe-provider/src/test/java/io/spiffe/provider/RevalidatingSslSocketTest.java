package io.spiffe.provider;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests {@link RevalidatingSslSocket} against a scripted delegate that records what reaches it.
 */
class RevalidatingSslSocketTest {

    private static final int TIMEOUT_SECONDS = 10;

    private final SSLSocket delegate = mock(SSLSocket.class);
    private final SSLSession session = mock(SSLSession.class);
    // Registered like SunJSSE does: a set, matched with equals and hashCode.
    private final Set<HandshakeCompletedListener> registered = new LinkedHashSet<>();
    private final ByteArrayOutputStream written = new ByteArrayOutputStream();
    private final CountDownLatch checkEntered = new CountDownLatch(1);
    private final CountDownLatch releaseCheck = new CountDownLatch(1);
    private volatile boolean holdCheck;
    private volatile boolean reject;
    // A peer certificate that the trust manager rejects, while it accepts the others.
    private volatile X509Certificate rejectedLeaf;
    // Checks run under the socket's handshake lock, one at a time, but on the threads of the operations.
    private volatile int checks;
    private final X509TrustManager trustManager;
    private RevalidatingSslSocket socket;

    RevalidatingSslSocketTest() throws Exception {
        X509Certificate certificate = mock(X509Certificate.class);
        when(session.getPeerCertificates()).thenReturn(new X509Certificate[]{certificate});
        when(delegate.getSession()).thenReturn(session);
        when(delegate.getUseClientMode()).thenReturn(true);
        when(delegate.getInputStream()).thenReturn(new ByteArrayInputStream(new byte[]{1, 2, 3}));
        when(delegate.getOutputStream()).thenReturn(written);
        doAnswer(invocation -> registered.add(invocation.getArgument(0)))
                .when(delegate).addHandshakeCompletedListener(any());
        doAnswer(invocation -> {
            if (!registered.remove((HandshakeCompletedListener) invocation.getArgument(0))) {
                throw new IllegalArgumentException("listener not registered");
            }
            return null;
        }).when(delegate).removeHandshakeCompletedListener(any());
        trustManager = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                checkServerTrusted(chain, authType);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                checks++;
                if (holdCheck) {
                    checkEntered.countDown();
                    try {
                        if (!releaseCheck.await(10, TimeUnit.SECONDS)) {
                            throw new CertificateException("the test did not release the check");
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new CertificateException(e);
                    }
                }
                if (reject || (rejectedLeaf != null && chain[0] == rejectedLeaf)) {
                    throw new CertificateException("rejected");
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        socket = new RevalidatingSslSocket(delegate, SSLContext.getDefault(), new PeerRevalidator(trustManager));
    }

    private enum BlockingOperation {
        START_HANDSHAKE, READ, WRITE, GET_SESSION;

        void run(SSLSocket socket) throws IOException {
            switch (this) {
                case START_HANDSHAKE:
                    socket.startHandshake();
                    break;
                case READ:
                    socket.getInputStream().read();
                    break;
                case WRITE:
                    socket.getOutputStream().write(1);
                    break;
                default:
                    socket.getSession();
            }
        }
    }

    // A monitor held across the blocking handshake pins the carrier of a virtual thread on JDK 21 to 23.
    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(BlockingOperation.class)
    void blockingHandshake_holdsNoMonitorOfTheWrapper(BlockingOperation operation) throws Exception {
        CountDownLatch handshakeEntered = new CountDownLatch(1);
        CountDownLatch releaseHandshake = new CountDownLatch(1);
        doAnswer(invocation -> {
            handshakeEntered.countDown();
            assertTrue(releaseHandshake.await(10, TimeUnit.SECONDS));
            return null;
        }).when(delegate).startHandshake();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            long[] threadId = new long[1];
            Future<?> blocked = executor.submit(() -> {
                threadId[0] = Thread.currentThread().getId();
                operation.run(socket);
                return null;
            });
            assertTrue(handshakeEntered.await(10, TimeUnit.SECONDS));

            java.lang.management.ThreadInfo info = java.lang.management.ManagementFactory.getThreadMXBean()
                    .getThreadInfo(new long[]{threadId[0]}, true, false)[0];
            List<String> held = new ArrayList<>();
            for (java.lang.management.MonitorInfo monitor : info.getLockedMonitors()) {
                if (monitor.getLockedStackFrame().getClassName().startsWith(RevalidatingSslSocket.class.getName())) {
                    held.add(monitor.getClassName() + " at " + monitor.getLockedStackFrame());
                }
            }
            releaseHandshake.countDown();
            blocked.get(10, TimeUnit.SECONDS);
            assertTrue(held.isEmpty(), () -> "monitors held during the handshake: " + held);
        } finally {
            releaseHandshake.countDown();
            executor.shutdownNow();
        }
    }

    // Fires the event of the handshake to every listener the delegate holds, on the calling thread.
    // Waits until the socket has delivered the handshake events it can deliver: listeners run on a thread of the
    // socket's own.
    private void awaitDelivery() throws InterruptedException {
        assertTrue(socket.awaitDeliveryIdle(TimeUnit.SECONDS.toMillis(TIMEOUT_SECONDS)),
                "listener delivery did not end");
    }

    private void completeHandshake() {
        completeHandshake(session);
    }

    private void completeHandshake(SSLSession completed) {
        HandshakeCompletedEvent event = new HandshakeCompletedEvent(delegate, completed);
        for (HandshakeCompletedListener listener : new ArrayList<>(registered)) {
            listener.handshakeCompleted(event);
        }
    }

    // Records the events it receives, from whichever thread calls it. The check must have run before any of them: an
    // event that arrives earlier fails the test, wherever the wrapper delivers it.
    private final class Recorder implements HandshakeCompletedListener {
        final List<HandshakeCompletedEvent> events = java.util.Collections.synchronizedList(new ArrayList<>());
        final List<Thread> threads = java.util.Collections.synchronizedList(new ArrayList<>());
        volatile boolean beforeTheCheck;

        @Override
        public void handshakeCompleted(HandshakeCompletedEvent event) {
            beforeTheCheck |= checks < 1;
            threads.add(Thread.currentThread());
            events.add(event);
        }

        // Waits, with a bound, until the listener has received the given number of events.
        void await(int count) throws InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
            while (events.size() < count && System.nanoTime() < deadline) {
                Thread.sleep(2);
            }
            assertFalse(beforeTheCheck, "an event arrived before the check");
            assertTrue(events.size() >= count, "events received: " + events.size() + ", expected " + count);
        }
    }

    // Listeners that are equal to each other, as SunJSSE would treat them.
    private static final class Named implements HandshakeCompletedListener {
        final String name;
        final List<String> calls;

        Named(String name, List<String> calls) {
            this.name = name;
            this.calls = calls;
        }

        @Override
        public void handshakeCompleted(HandshakeCompletedEvent event) {
            calls.add(name);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Named && ((Named) other).name.equals(name);
        }

        @Override
        public int hashCode() {
            return Objects.hash(name);
        }
    }

    @Test
    void registeringTheSameListenerTwice_andRemovingItOnce_leavesNothingRegistered() {
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        socket.addHandshakeCompletedListener(listener);

        socket.removeHandshakeCompletedListener(listener);

        assertTrue(registered.isEmpty(), "an adapter is still registered with the delegate");
        completeHandshake();
        assertTrue(listener.events.isEmpty());
        assertThrows(IllegalArgumentException.class, () -> socket.removeHandshakeCompletedListener(listener));
    }

    @Test
    void equalListeners_areOneRegistration() throws Exception {
        List<String> calls = java.util.Collections.synchronizedList(new ArrayList<>());
        Named first = new Named("a", calls);
        Named equal = new Named("a", calls);
        socket.addHandshakeCompletedListener(first);
        socket.addHandshakeCompletedListener(equal);
        socket.startHandshake();

        completeHandshake();
        awaitDelivery();
        assertEquals(Arrays.asList("a"), calls);

        socket.removeHandshakeCompletedListener(equal);
        assertTrue(registered.isEmpty());
        completeHandshake();
        awaitDelivery();
        assertEquals(Arrays.asList("a"), calls);
    }

    @Test
    void aFailedRemoval_keepsTheRegistration() {
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        doThrow(new IllegalStateException("closed")).when(delegate).removeHandshakeCompletedListener(any());

        assertThrows(IllegalStateException.class, () -> socket.removeHandshakeCompletedListener(listener));

        doAnswer(invocation -> registered.remove((HandshakeCompletedListener) invocation.getArgument(0)))
                .when(delegate).removeHandshakeCompletedListener(any());
        socket.removeHandshakeCompletedListener(listener);
        assertTrue(registered.isEmpty());
    }

    @Test
    void listener_receivesTheValidatingSocket_afterTheCheckPasses() throws Exception {
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        socket.startHandshake();

        completeHandshake();

        listener.await(1);
        assertSame(socket, listener.events.get(0).getSocket());
        assertSame(session, listener.events.get(0).getSession());
        assertEquals(1, checks);
    }

    // An event that the provider reports for a handshake whose check rejects the peer reaches no listener.
    @Test
    void listener_isNotCalledForARejectedPeer() throws Exception {
        providerCallsListenersInsideStartHandshake();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        reject = true;

        assertThrows(SSLHandshakeException.class, socket::startHandshake);
        completeHandshake();

        awaitDelivery();
        assertEquals(1, checks);
        assertTrue(listener.events.isEmpty(), "a rejected peer was reported to the listener");
        assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(1));
    }

    @Test
    void zeroLengthAndInvalidStreamOperations_doNotStartTheHandshake() throws Exception {
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();

        assertEquals(0, in.read(new byte[4], 1, 0));
        assertEquals(0, in.read(new byte[0]));
        assertEquals(0, in.skip(0));
        assertEquals(0, in.skip(-1));
        out.write(new byte[4], 2, 0);
        out.write(new byte[0]);
        assertThrows(NullPointerException.class, () -> in.read(null, 0, 1));
        assertThrows(IndexOutOfBoundsException.class, () -> in.read(new byte[4], -1, 1));
        assertThrows(IndexOutOfBoundsException.class, () -> in.read(new byte[4], 2, 3));
        assertThrows(IndexOutOfBoundsException.class, () -> in.read(new byte[4], 0, -1));
        assertThrows(NullPointerException.class, () -> out.write(null, 0, 1));
        assertThrows(IndexOutOfBoundsException.class, () -> out.write(new byte[4], 3, 2));
        assertThrows(IndexOutOfBoundsException.class, () -> out.write(new byte[4], 0, -1));

        verify(delegate, never()).startHandshake();
        assertEquals(0, checks);
        assertEquals(0, written.size());
    }

    @Test
    void firstRealApplicationIo_stillValidatesOnce() throws Exception {
        assertEquals(2, socket.getInputStream().read(new byte[2], 0, 2));
        socket.getOutputStream().write(new byte[]{5}, 0, 1);
        assertEquals(1, socket.getInputStream().skip(1));

        verify(delegate, times(1)).startHandshake();
        assertEquals(1, checks);
        assertEquals(1, written.size());
    }

    @Test
    void rejection_isNotMaskedByFailuresWhileCleaningUp() throws Exception {
        IllegalStateException invalidateFailure = new IllegalStateException("invalidate");
        IllegalStateException closeFailure = new IllegalStateException("close");
        doThrow(invalidateFailure).when(session).invalidate();
        doThrow(closeFailure).when(delegate).close();
        reject = true;

        SSLHandshakeException first = assertThrows(SSLHandshakeException.class, socket::startHandshake);

        assertTrue(first.getCause() instanceof CertificateException);
        assertTrue(Arrays.asList(first.getSuppressed()).contains(invalidateFailure));
        assertTrue(Arrays.asList(first.getSuppressed()).contains(closeFailure));
        SSLHandshakeException later = assertThrows(SSLHandshakeException.class, socket::startHandshake);
        assertSame(first, later.getCause());
        assertThrows(SSLHandshakeException.class, () -> socket.getInputStream().read());
    }

    // Stands in for the delegate: it keeps what it is given, and reading it takes a lock that the callback thread
    // holds, as JSSE holds its own lock while it calls the selector.
    private final java.util.concurrent.locks.ReentrantLock providerLock = new java.util.concurrent.locks.ReentrantLock();
    private final java.util.concurrent.atomic.AtomicReference<BiFunction<SSLSocket, List<String>, String>> installed =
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
        BiFunction<SSLSocket, List<String>, String> first = (s, protocols) -> "first";
        BiFunction<SSLSocket, List<String>, String> second = (s, protocols) -> "second";
        socket.setHandshakeApplicationProtocolSelector(first);
        doThrow(new UnsupportedOperationException()).when(delegate).setHandshakeApplicationProtocolSelector(any());

        assertThrows(UnsupportedOperationException.class, () -> socket.setHandshakeApplicationProtocolSelector(second));

        assertSame(first, socket.getHandshakeApplicationProtocolSelector());
    }

    @Test
    void protocolSelector_receivesTheWrapper_andTheGetterReportsUnsupportedProviders() {
        delegateKeepsTheSelector(null);
        List<SSLSocket> received = new java.util.ArrayList<>();
        socket.setHandshakeApplicationProtocolSelector((s, protocols) -> {
            received.add(s);
            return "h2";
        });

        assertEquals("h2", installed.get().apply(delegate, Arrays.asList("h2")));
        assertSame(socket, received.get(0));

        when(delegate.getHandshakeApplicationProtocolSelector()).thenThrow(new UnsupportedOperationException());
        assertThrows(UnsupportedOperationException.class, socket::getHandshakeApplicationProtocolSelector);
    }

    // JSSE calls the selector while it holds its lock, and the selector may read the selector. With a lock of the
    // wrapper's own, that and a concurrent getter call wait for each other.
    @Test
    void protocolSelector_getterCalledByTheCallbackDoesNotDeadlockWithAConcurrentGetter() throws Exception {
        java.util.concurrent.CountDownLatch otherInsideGetter = new java.util.concurrent.CountDownLatch(1);
        delegateKeepsTheSelector(otherInsideGetter);
        BiFunction<SSLSocket, List<String>, String> selector = (s, protocols) -> "h2";
        socket.setHandshakeApplicationProtocolSelector(selector);
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(2);
        try {
            java.util.concurrent.CountDownLatch callbackHoldsLock = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.Future<?> callback = pool.submit(() -> {
                providerLock.lock();
                try {
                    callbackHoldsLock.countDown();
                    assertTrue(otherInsideGetter.await(10, java.util.concurrent.TimeUnit.SECONDS));
                    assertSame(selector, socket.getHandshakeApplicationProtocolSelector());
                } finally {
                    providerLock.unlock();
                }
                return null;
            });
            assertTrue(callbackHoldsLock.await(10, java.util.concurrent.TimeUnit.SECONDS));
            java.util.concurrent.Future<?> other = pool.submit(() -> socket.getHandshakeApplicationProtocolSelector());

            callback.get(5, java.util.concurrent.TimeUnit.SECONDS);
            other.get(5, java.util.concurrent.TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
            assertTrue(pool.awaitTermination(10, java.util.concurrent.TimeUnit.SECONDS), "threads are still blocked");
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void explicitRecheck_holdsBackNewIoAndSessionAccess(boolean rejectRecheck) throws Exception {
        socket.startHandshake();
        InputStream input = socket.getInputStream();
        OutputStream output = socket.getOutputStream();
        holdCheck = true;
        reject = rejectRecheck;
        ExecutorService executor = Executors.newFixedThreadPool(4);
        try {
            Future<Void> recheck = executor.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertTrue(checkEntered.await(10, TimeUnit.SECONDS));

            CountDownLatch started = new CountDownLatch(3);
            Future<Integer> reading = executor.submit(() -> {
                started.countDown();
                return input.read();
            });
            Future<Void> writing = executor.submit(() -> {
                started.countDown();
                output.write(7);
                return null;
            });
            Future<SSLSession> sessionLookup = executor.submit(() -> {
                started.countDown();
                return socket.getSession();
            });
            assertTrue(started.await(10, TimeUnit.SECONDS));
            for (Future<?> operation : Arrays.asList(reading, writing, sessionLookup)) {
                assertThrows(TimeoutException.class, () -> operation.get(200, TimeUnit.MILLISECONDS),
                        "operation finished during the recheck");
            }
            assertEquals(0, input.available());
            assertEquals(0, written.size());

            releaseCheck.countDown();
            if (rejectRecheck) {
                for (Future<?> operation : Arrays.asList(recheck, reading, writing)) {
                    ExecutionException failure = assertThrows(ExecutionException.class,
                            () -> operation.get(10, TimeUnit.SECONDS));
                    assertTrue(failure.getCause() instanceof SSLHandshakeException);
                }
                SSLSession rejected = sessionLookup.get(10, TimeUnit.SECONDS);
                assertThrows(SSLPeerUnverifiedException.class, rejected::getPeerCertificates);
                assertEquals(0, written.size());
            } else {
                recheck.get(10, TimeUnit.SECONDS);
                writing.get(10, TimeUnit.SECONDS);
                assertEquals(1, reading.get(10, TimeUnit.SECONDS));
                assertEquals(1, written.size());
                assertSame(session, sessionLookup.get(10, TimeUnit.SECONDS));
            }
        } finally {
            releaseCheck.countDown();
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS));
        }
    }

    @Test
    void sessionLookupFromTheFirstHandshakeDoesNotStartAnotherHandshake() throws Exception {
        doAnswer(invocation -> {
            SSLSession pending = socket.getSession();
            assertThrows(SSLPeerUnverifiedException.class, pending::getPeerCertificates);
            return null;
        }).when(delegate).startHandshake();

        socket.startHandshake();

        verify(delegate, times(1)).startHandshake();
        assertSame(session, socket.getSession());
    }

    @Test
    void sessionLookupFromARecheckDoesNotStartAnotherHandshake() throws Exception {
        socket.startHandshake();
        doAnswer(invocation -> {
            // The provider has not replaced the checked session yet.
            assertSame(session, socket.getSession());
            assertThrows(SSLHandshakeException.class, socket::startHandshake);
            return null;
        }).when(delegate).startHandshake();

        socket.startHandshake();

        verify(delegate, times(2)).startHandshake();
        assertSame(session, socket.getSession());
    }

    // The provider's handshake for a recheck can wait for a writer that is blocked until the peer reads, and the
    // peer reads only once this side reads. New reads and writes therefore wait only for the check, not for the
    // provider's handshake.
    @Test
    void recheck_letsNewIoReachTheProviderDuringItsHandshake() throws Exception {
        socket.startHandshake();
        InputStream input = socket.getInputStream();
        OutputStream output = socket.getOutputStream();
        CountDownLatch handshakeEntered = new CountDownLatch(1);
        CountDownLatch releaseHandshake = new CountDownLatch(1);
        doAnswer(invocation -> {
            handshakeEntered.countDown();
            assertTrue(releaseHandshake.await(10, TimeUnit.SECONDS));
            return null;
        }).when(delegate).startHandshake();
        ExecutorService executor = Executors.newFixedThreadPool(3);
        try {
            Future<Void> recheck = executor.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertTrue(handshakeEntered.await(10, TimeUnit.SECONDS));

            assertEquals(1, executor.submit(() -> input.read()).get(5, TimeUnit.SECONDS));
            executor.submit(() -> {
                output.write(7);
                return null;
            }).get(5, TimeUnit.SECONDS);
            assertEquals(1, written.size());

            releaseHandshake.countDown();
            recheck.get(10, TimeUnit.SECONDS);
            assertEquals(2, checks, "the recheck still validates the peer");
        } finally {
            releaseHandshake.countDown();
            executor.shutdownNow();
        }
    }

    // As on engines, the handshake session of a resumed handshake carries the cached peer before it is checked.
    @Test
    void handshakeSession_withholdsThePeer() throws Exception {
        when(delegate.getHandshakeSession()).thenReturn(session);
        when(session.getPacketBufferSize()).thenReturn(100);

        SSLSession view = socket.getHandshakeSession();

        assertThrows(SSLPeerUnverifiedException.class, view::getPeerCertificates);
        assertEquals(100, view.getPacketBufferSize());
        // One view for each handshake session, as on engines.
        assertSame(view, socket.getHandshakeSession(), "one view while the handshake session is the same");
        SSLSession next = mock(SSLSession.class);
        when(delegate.getHandshakeSession()).thenReturn(next);
        assertNotSame(view, socket.getHandshakeSession());

        when(delegate.getHandshakeSession()).thenReturn(null);
        assertNull(socket.getHandshakeSession(), "no handshake in progress");
    }

    // As SunJSSE does, a getSession() whose implicit handshake times out closes the socket instead of leaving it
    // open in the middle of the handshake.
    @Test
    void sessionLookupWhoseHandshakeTimesOut_closesTheSocket() throws Exception {
        doThrow(new java.net.SocketTimeoutException("Read timed out")).when(delegate).startHandshake();

        SSLSession failed = socket.getSession();

        assertThrows(SSLPeerUnverifiedException.class, failed::getPeerCertificates);
        verify(delegate).close();
    }

    // Conscrypt calls listeners on the handshaking thread, inside startHandshake(), before the check.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void listenerCalledInsideTheProviderHandshake_runsAfterTheCheck(boolean rejectPeer) throws Exception {
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        reject = rejectPeer;
        doAnswer(invocation -> {
            completeHandshake();
            assertEquals(0, checks, "the event arrived before the check");
            return null;
        }).when(delegate).startHandshake();

        if (rejectPeer) {
            assertThrows(SSLHandshakeException.class, socket::startHandshake);
            awaitDelivery();
            assertTrue(listener.events.isEmpty(), "a rejected peer was reported to the listener");
        } else {
            socket.startHandshake();
            listener.await(1);
            assertSame(socket, listener.events.get(0).getSocket());
        }
        assertEquals(1, checks);
    }

    // A listener is application code and may read from the socket. Here the provider calls listeners inside
    // startHandshake(), as Conscrypt does, during an explicit recheck, while another thread's read has returned from
    // the provider and waits for the check. The listener's read needs the reader to finish, and the reader needs the
    // recheck to let go, so the listener must not be called while the recheck still holds the socket's handshake
    // lock. Both calls must finish.
    @Test
    void listenerThatReads_duringARecheck_doesNotDeadlockWithAReaderWaitingForTheCheck() throws Exception {
        socket.startHandshake();
        doAnswer(invocation -> {
            completeHandshake();
            return null;
        }).when(delegate).startHandshake();
        AtomicReference<Thread> reader = new AtomicReference<>();
        CountDownLatch readerInside = new CountDownLatch(1);
        CountDownLatch releaseRead = new CountDownLatch(1);
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() throws IOException {
                if (Thread.currentThread() == reader.get()) {
                    readerInside.countDown();
                    await(releaseRead);
                    return 1;
                }
                return 2;
            }
        });
        InputStream input = socket.getInputStream();
        AtomicInteger readByListener = new AtomicInteger(-2);
        Recorder recorder = new Recorder();
        socket.addHandshakeCompletedListener(event -> {
            recorder.handshakeCompleted(event);
            try {
                readByListener.set(input.read());
            } catch (IOException e) {
                readByListener.set(-3);
            }
        });
        // Daemon threads: a deadlock must fail the test, not keep the JVM alive.
        ExecutorService threads = Executors.newFixedThreadPool(2, runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        });
        try {
            Future<Integer> read = threads.submit(() -> {
                reader.set(Thread.currentThread());
                return input.read();
            });
            assertTrue(readerInside.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            holdCheck = true;
            Future<?> recheck = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertTrue(checkEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            // The reader returns from the provider while the check runs, and waits for it.
            releaseRead.countDown();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
            while (reader.get().getState() != Thread.State.WAITING && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(Thread.State.WAITING, reader.get().getState(), "the reader does not wait for the check");
            releaseCheck.countDown();

            recheck.get(5, TimeUnit.SECONDS);
            assertEquals(1, read.get(5, TimeUnit.SECONDS));
            awaitDelivery();
            assertEquals(2, readByListener.get());
            assertEquals(1, recorder.events.size());
        } finally {
            releaseRead.countDown();
            releaseCheck.countDown();
            threads.shutdownNow();
        }
    }

    // Events that the provider delivers inside its handshake are held until the check, like those that arrive on
    // another thread. Here the first is for a session that was replaced before the check. The listener is called
    // for each, with the session the check covered, and never with the replaced one.
    @Test
    void eventsDeliveredInsideTheProviderHandshake_reachTheListenerWithTheCheckedSession() throws Exception {
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        SSLSession replaced = renegotiatedSession();
        doAnswer(invocation -> {
            completeHandshake(replaced);
            completeHandshake();
            return null;
        }).when(delegate).startHandshake();

        socket.startHandshake();

        listener.await(2);
        awaitDelivery();
        assertEquals(2, listener.events.size());
        assertSame(session, listener.events.get(0).getSession(),
                "the listener received a session that was not checked");
        assertSame(session, listener.events.get(1).getSession());
        assertEquals(1, checks);
    }

    // A listener that throws does not keep the other listeners from running, and its exception reaches no call on the
    // socket: it is logged, as SunJSSE leaves it to the thread that called the listener.
    @Test
    void listenerThatThrows_neitherStopsTheOtherListenersNorFailsACallOnTheSocket() throws Exception {
        providerCallsListenersInsideStartHandshake();
        AtomicInteger failingCalls = new AtomicInteger();
        socket.addHandshakeCompletedListener(event -> {
            failingCalls.incrementAndGet();
            throw new IllegalStateException("the listener failed");
        });
        Recorder second = new Recorder();
        socket.addHandshakeCompletedListener(second);

        socket.startHandshake();

        second.await(1);
        awaitDelivery();
        assertEquals(1, failingCalls.get());
        assertSame(session, socket.getSession());
        assertEquals(1, input().read());
        awaitDelivery();
        assertEquals(1, failingCalls.get(), "an event was delivered again");
        assertEquals(1, second.events.size(), "an event was delivered again");
    }

    // An Error from a listener is logged too, and reaches no call on the socket: rethrown on the thread that calls
    // listeners, it would only stop the delivery of the other events.
    // The delivery thread looks the session up before it calls a listener. An Error there must not end the delivery
    // for good: that event is dropped, and the events reported after it are delivered.
    @Test
    void errorWhileLookingUpTheSessionForAnEvent_doesNotStopTheLaterEvents() throws Exception {
        socket.startHandshake();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        AtomicBoolean failNextLookup = new AtomicBoolean(true);
        when(delegate.getSession()).thenAnswer(invocation -> {
            if (Thread.currentThread().getName().equals("SPIFFE TLS handshake listeners")
                    && failNextLookup.getAndSet(false)) {
                throw new AssertionError("the provider failed");
            }
            return session;
        });

        completeHandshake();
        awaitDelivery();
        assertFalse(failNextLookup.get(), "the delivery did not look the session up");
        completeHandshake();

        listener.await(1);
        awaitDelivery();
        assertEquals(1, listener.events.size());
        assertSame(session, listener.events.get(0).getSession());
    }

    @Test
    void listenerThatThrowsAnError_doesNotStopTheOtherListeners() throws Exception {
        providerCallsListenersInsideStartHandshake();
        socket.addHandshakeCompletedListener(event -> {
            throw new StackOverflowError("the listener failed");
        });
        Recorder second = new Recorder();
        socket.addHandshakeCompletedListener(second);

        socket.startHandshake();

        second.await(1);
        awaitDelivery();
        assertSame(session, socket.getSession());
        assertEquals(1, second.events.size());
    }

    private static int readOneByte(InputStream input, boolean arrayRead) throws IOException {
        if (!arrayRead) {
            return input.read();
        }
        byte[] buffer = new byte[1];
        return input.read(buffer, 0, 1) < 0 ? -1 : buffer[0];
    }

    private void providerCallsListenersInsideStartHandshake() throws IOException {
        doAnswer(invocation -> {
            completeHandshake();
            return null;
        }).when(delegate).startHandshake();
    }

    private static ExecutorService daemonThread() {
        return Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        });
    }

    // With a provider that calls listeners inside its handshake, as Conscrypt does, the first handshake usually
    // starts inside a write, a read or getSession(). Whichever call started it, the listener is called once the
    // check passed, on a thread of its own, as SunJSSE calls listeners.
    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(BlockingOperation.class)
    void listenerOfAHandshakeStartedByAnyOperation_isCalledOnItsOwnThreadAfterTheCheck(BlockingOperation operation)
            throws Exception {
        providerCallsListenersInsideStartHandshake();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        operation.run(socket);

        listener.await(1);
        awaitDelivery();
        assertEquals(1, listener.events.size());
        assertSame(socket, listener.events.get(0).getSocket());
        assertSame(session, listener.events.get(0).getSession());
        assertNotSame(Thread.currentThread(), listener.threads.get(0));
    }

    // The provider reports a handshake to the listener inside a read, and that same read then installs a session
    // that the check rejects. The listener runs on its own thread, before or after that check: either way it never
    // receives the rejected session, and nothing is delivered once the rejection is recorded.
    @Test
    void eventReportedInsideARead_thatInstallsARejectedSession_neverCarriesThatSession() throws Exception {
        socket.startHandshake();
        SSLSession rejected = renegotiatedSession();
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                completeHandshake();
                current.set(rejected);
                return 7;
            }
        });
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        reject = true;

        assertThrows(SSLHandshakeException.class, () -> socket.getInputStream().read());
        awaitDelivery();
        int delivered = listener.events.size();

        for (HandshakeCompletedEvent event : new ArrayList<>(listener.events)) {
            assertSame(session, event.getSession(), "the listener received the rejected session");
        }
        completeHandshake();
        awaitDelivery();
        assertEquals(delivered, listener.events.size(), "an event was delivered after the rejection");
    }

    // Two listeners wait for the same handshake. The first one checks the peer again, with startHandshake(), under
    // a policy that no longer accepts it, and catches the rejection. From then on the peer is rejected for good, so
    // the second listener is not handed its session.
    @Test
    void listenerWhoseRecheckRejectsThePeer_stopsTheDeliveryToTheListenersAfterIt() throws Exception {
        providerCallsListenersInsideStartHandshake();
        AtomicReference<Throwable> recheck = new AtomicReference<>();
        socket.addHandshakeCompletedListener(event -> {
            reject = true;
            try {
                socket.startHandshake();
            } catch (IOException e) {
                recheck.set(e);
            }
        });
        Recorder second = new Recorder();
        socket.addHandshakeCompletedListener(second);

        socket.startHandshake();

        awaitDelivery();
        assertTrue(recheck.get() instanceof SSLHandshakeException, String.valueOf(recheck.get()));
        assertTrue(second.events.isEmpty(), "a listener was handed the session of a peer that was just rejected");
        assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(1));
        awaitDelivery();
        assertTrue(second.events.isEmpty());
    }

    // getSession() starts the handshake and returns the session that passed its check. The listener runs afterwards,
    // on its own thread, and has the peer rejected. From then on getSession() returns no peer.
    @Test
    void sessionLookupAfterAListenerHadThePeerRejected_returnsASessionWithoutThePeer() throws Exception {
        providerCallsListenersInsideStartHandshake();
        AtomicReference<Throwable> recheck = new AtomicReference<>();
        socket.addHandshakeCompletedListener(event -> {
            reject = true;
            try {
                socket.startHandshake();
            } catch (IOException e) {
                recheck.set(e);
            }
        });

        SSLSession first = socket.getSession();
        awaitDelivery();

        assertSame(session, first, "the session that passed the check was not returned");
        assertTrue(recheck.get() instanceof SSLHandshakeException, String.valueOf(recheck.get()));
        assertThrows(SSLPeerUnverifiedException.class, () -> socket.getSession().getPeerCertificates());
    }

    // A listener completes another handshake, whose session passes the check. From then on getSession() returns
    // that session, the one the socket uses.
    @Test
    void sessionLookupAfterAListenerInstalledAnotherSession_returnsThatSession() throws Exception {
        providerCallsListenersInsideStartHandshake();
        SSLSession renegotiated = renegotiatedSession();
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        AtomicBoolean once = new AtomicBoolean(true);
        socket.addHandshakeCompletedListener(event -> {
            if (once.compareAndSet(true, false)) {
                current.set(renegotiated);
                try {
                    socket.startHandshake();
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }
        });

        SSLSession first = socket.getSession();
        awaitDelivery();

        assertSame(session, first);
        assertEquals(2, checks, "the listener's handshake was not checked");
        assertSame(renegotiated, socket.getSession());
    }

    // Two listeners wait for the same handshake. The first one completes another handshake, whose session passes
    // the check and replaces the first. The second listener is called for both handshakes, each time with the
    // session that the socket uses now, and never with the one that was replaced before its turn came.
    @Test
    void listenerWhoseHandshakeReplacesTheSession_keepsTheReplacedSessionFromTheListenersAfterIt() throws Exception {
        SSLSession renegotiated = renegotiatedSession();
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        doAnswer(invocation -> {
            completeHandshake(current.get());
            return null;
        }).when(delegate).startHandshake();
        AtomicBoolean once = new AtomicBoolean(true);
        socket.addHandshakeCompletedListener(event -> {
            if (once.compareAndSet(true, false)) {
                current.set(renegotiated);
                try {
                    socket.startHandshake();
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }
        });
        Recorder second = new Recorder();
        socket.addHandshakeCompletedListener(second);

        socket.startHandshake();

        second.await(2);
        awaitDelivery();
        assertEquals(2, checks);
        assertEquals(2, second.events.size(), "the listener was not called once for each handshake");
        assertSame(renegotiated, second.events.get(0).getSession());
        assertSame(renegotiated, second.events.get(1).getSession(),
                "the listener was handed the session that had been replaced");
    }

    // While listeners are being called, the provider can install another session, for example inside another
    // thread's read, that the socket has not checked yet. Before a listener receives it, it is checked: a listener
    // never receives a session that did not pass the check, and none after one that the check rejects.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void sessionThatTheProviderInstalledButThatIsNotCheckedYet_isCheckedBeforeAListenerReceivesIt(boolean rejected)
            throws Exception {
        providerCallsListenersInsideStartHandshake();
        SSLSession unchecked = renegotiatedSession();
        if (rejected) {
            rejectedLeaf = (X509Certificate) unchecked.getPeerCertificates()[0];
        }
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        socket.addHandshakeCompletedListener(event -> current.set(unchecked));
        Recorder second = new Recorder();
        socket.addHandshakeCompletedListener(second);

        socket.startHandshake();
        awaitDelivery();

        assertEquals(2, checks, "the installed session was not checked");
        if (rejected) {
            assertTrue(second.events.isEmpty(), "a listener was called after the peer was rejected");
            assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(1));
        } else {
            assertEquals(1, second.events.size());
            assertSame(unchecked, second.events.get(0).getSession());
        }
    }

    // The provider reports a handshake to the listener and then fails that same startHandshake() call, for example
    // with a timeout. No check ran, so the listener is not called. The event waits for a check that passes: when the
    // next attempt succeeds, the listener is called once for each event the provider reported.
    @Test
    void eventOfAStartHandshakeCallThatFailed_waitsForACheckThatPasses() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        doAnswer(invocation -> {
            completeHandshake();
            if (attempts.incrementAndGet() == 1) {
                throw new java.net.SocketTimeoutException("Read timed out");
            }
            return null;
        }).when(delegate).startHandshake();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        assertThrows(java.net.SocketTimeoutException.class, socket::startHandshake);
        awaitDelivery();
        assertTrue(listener.events.isEmpty(), "the listener was called although no check had run");

        socket.startHandshake();
        listener.await(2);
        awaitDelivery();
        assertEquals(2, listener.events.size());
        assertSame(session, listener.events.get(1).getSession());
    }

    private enum InitiatingOperation { WRITE, WRITE_ARRAY, GET_SESSION }

    // A listener reads, and inside that read the provider installs another session and then times out, so the read
    // never gets to check it. The listener catches the timeout. The next operation must not go on with that session
    // unchecked: here the trust manager rejects it, so a write fails without handing its data to the provider, and
    // getSession() returns no peer.
    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(InitiatingOperation.class)
    void sessionThatAListenersReadInstalledWithoutACheck_isCheckedBeforeTheNextOperationGoesOn(
            InitiatingOperation operation) throws Exception {
        providerCallsListenersInsideStartHandshake();
        SSLSession installed = renegotiatedSession();
        rejectedLeaf = (X509Certificate) installed.getPeerCertificates()[0];
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() throws IOException {
                current.set(installed);
                throw new java.net.SocketTimeoutException("Read timed out");
            }
        });
        AtomicInteger writes = new AtomicInteger();
        when(delegate.getOutputStream()).thenReturn(new OutputStream() {
            @Override
            public void write(int value) {
                writes.incrementAndGet();
            }

            @Override
            public void write(byte[] buffer, int offset, int length) {
                writes.incrementAndGet();
            }
        });
        AtomicReference<Throwable> readByListener = new AtomicReference<>();
        socket.addHandshakeCompletedListener(event -> {
            try {
                socket.getInputStream().read();
            } catch (IOException e) {
                readByListener.set(e);
            }
        });
        socket.startHandshake();
        awaitDelivery();
        assertTrue(readByListener.get() instanceof java.net.SocketTimeoutException, String.valueOf(readByListener));
        assertEquals(1, checks, "the installed session was checked too early to show anything");

        switch (operation) {
            case WRITE:
                assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(1));
                break;
            case WRITE_ARRAY:
                assertThrows(SSLHandshakeException.class,
                        () -> socket.getOutputStream().write(new byte[]{1, 2}, 0, 2));
                break;
            default:
                assertThrows(SSLPeerUnverifiedException.class, () -> socket.getSession().getPeerCertificates(),
                        "getSession() returned a peer although the session had changed and was rejected");
        }

        assertEquals(0, writes.get(), "the provider was handed data under a session that was not checked");
        assertEquals(2, checks, "the installed session was not checked");
    }

    // Some providers may return another object from getSession() on every call. After a listener ran, the socket
    // checks the session once more, and does not wait for it to stop changing: the write goes through.
    @Test
    void providerWhoseSessionObjectChangesOnEveryCall_stillWritesAfterAListenerRan() throws Exception {
        providerCallsListenersInsideStartHandshake();
        when(delegate.getSession()).thenAnswer(invocation -> renegotiatedSession());
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        socket.getOutputStream().write(1);

        listener.await(1);
        awaitDelivery();
        assertEquals(1, listener.events.size());
        assertEquals(1, written.size(), "the write did not reach the provider");
        assertTrue(checks <= 4, "checks: " + checks);
    }

    // A provider can complete a handshake inside flush(), as Conscrypt's engine socket can, here a renegotiation on a
    // validated socket, and call the listeners there, on the flushing thread, inside a lock of its own. Meanwhile
    // another thread's startHandshake() waits for that provider lock. Both calls must finish: the listener must not
    // need a lock of the socket on that thread. (Before the first check, a flush does not reach the provider.)
    @Test
    void listenerOfAHandshakeInsideFlush_doesNotDeadlockWithAConcurrentStartHandshake() throws Exception {
        socket.startHandshake();
        java.util.concurrent.locks.ReentrantLock providerLock = new java.util.concurrent.locks.ReentrantLock();
        CountDownLatch flushInsideProvider = new CountDownLatch(1);
        CountDownLatch handshakeInsideProvider = new CountDownLatch(1);
        doAnswer(invocation -> {
            handshakeInsideProvider.countDown();
            providerLock.lock();
            providerLock.unlock();
            return null;
        }).when(delegate).startHandshake();
        when(delegate.getOutputStream()).thenReturn(new OutputStream() {
            @Override
            public void write(int value) {
            }

            @Override
            public void flush() {
                providerLock.lock();
                try {
                    flushInsideProvider.countDown();
                    try {
                        handshakeInsideProvider.await(2, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    completeHandshake();
                } finally {
                    providerLock.unlock();
                }
            }
        });
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        OutputStream output = socket.getOutputStream();
        ExecutorService threads = Executors.newFixedThreadPool(2, runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        });
        try {
            Future<?> flush = threads.submit(() -> {
                output.flush();
                return null;
            });
            flushInsideProvider.await(2, TimeUnit.SECONDS);
            Future<?> handshake = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });

            flush.get(5, TimeUnit.SECONDS);
            handshake.get(5, TimeUnit.SECONDS);
            listener.await(1);
        } finally {
            threads.shutdownNow();
        }
    }

    // The check calls the verifier, which may look the session up. That nested call finds the handshake in progress
    // and returns a session without a peer. It must not cost the listener the event that the provider reported
    // inside this handshake.
    @Test
    void verifierThatLooksTheSessionUp_doesNotCostTheListenerItsEvent() throws Exception {
        X509TrustManager lookingUp = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                checkServerTrusted(chain, authType);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                trustManager.checkServerTrusted(chain, authType);
                socket.getSession();
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        socket = new RevalidatingSslSocket(delegate, SSLContext.getDefault(), new PeerRevalidator(lookingUp));
        providerCallsListenersInsideStartHandshake();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        socket.startHandshake();

        listener.await(1);
        assertSame(session, listener.events.get(0).getSession());
    }

    // A listener has the peer rejected, by checking it again under a narrowed policy. startHandshake() reports
    // success only for a handshake whose check passed with no rejection recorded before it returns: the listener runs
    // after startHandshake() has returned, and its rejection applies to what follows.
    @Test
    void startHandshake_doesNotReportSuccessForAHandshakeThatAListenerRejectsBeforeItReturns() throws Exception {
        providerCallsListenersInsideStartHandshake();
        CountDownLatch startHandshakeReturned = new CountDownLatch(1);
        AtomicBoolean listenerRanAfterStartHandshake = new AtomicBoolean();
        CountDownLatch rejected = new CountDownLatch(1);
        AtomicBoolean once = new AtomicBoolean(true);
        socket.addHandshakeCompletedListener(event -> {
            if (!once.compareAndSet(true, false)) {
                return;
            }
            try {
                listenerRanAfterStartHandshake.set(startHandshakeReturned.await(2, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            reject = true;
            try {
                socket.startHandshake();
            } catch (IOException e) {
                rejected.countDown();
            }
        });

        socket.startHandshake();
        startHandshakeReturned.countDown();

        assertTrue(rejected.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "the listener's recheck did not reject");
        assertTrue(listenerRanAfterStartHandshake.get(),
                "startHandshake() returned normally although a rejection was recorded before it returned");
        assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(1));
    }

    // Before the first check, a flush() has nothing to send: every write runs the handshake and its check first. It
    // returns without reaching the provider, so a provider that runs a whole handshake inside its flush, as
    // Conscrypt's can, does not get to run one there, unchecked. The next write runs the handshake and its check.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void flushBeforeTheFirstCheck_doesNotReachTheProvider_andTheNextWriteChecks(boolean rejectPeer) throws Exception {
        AtomicInteger flushes = new AtomicInteger();
        when(delegate.getOutputStream()).thenReturn(new OutputStream() {
            @Override
            public void write(int value) {
                written.write(value);
            }

            @Override
            public void flush() {
                flushes.incrementAndGet();
            }
        });
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        providerCallsListenersInsideStartHandshake();
        reject = rejectPeer;

        socket.getOutputStream().flush();

        assertEquals(0, flushes.get(), "the flush reached the provider before the first check");
        verify(delegate, never()).startHandshake();
        assertEquals(0, checks);
        if (rejectPeer) {
            assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(1));
            assertEquals(0, written.size(), "data reached the provider for a rejected peer");
            awaitDelivery();
            assertTrue(listener.events.isEmpty());
        } else {
            socket.getOutputStream().write(1);
            listener.await(1);
            assertEquals(1, written.size());
        }
        assertEquals(1, checks);
    }

    // A provider like Conscrypt: its flush() can run a whole handshake, here a resumed one, and buffer an application
    // record that arrived with the last handshake record. Its getSession() waits for a handshake in progress, and its
    // ALPN selector runs on the handshaking thread.
    private final class HandshakingFlushProvider {
        final SSLSession noSession = mock(SSLSession.class);
        final SSLSession resumed;
        final AtomicReference<SSLSession> current = new AtomicReference<>();
        final AtomicBoolean buffered = new AtomicBoolean();
        final AtomicReference<Thread> handshaking = new AtomicReference<>();
        final CountDownLatch handshakeDone = new CountDownLatch(1);
        volatile Runnable selector = () -> { };

        HandshakingFlushProvider() throws Exception {
            when(noSession.getCipherSuite()).thenReturn("SSL_NULL_WITH_NULL_NULL");
            when(noSession.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("no session"));
            resumed = renegotiatedSession();
            current.set(noSession);
            when(delegate.getSession()).thenAnswer(invocation -> {
                if (handshaking.get() != null) {
                    // Waits for the handshake in progress, as Conscrypt's does: on the handshaking thread, for good.
                    handshakeDone.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
                }
                return current.get();
            });
            when(delegate.getOutputStream()).thenReturn(new OutputStream() {
                @Override
                public void write(int value) {
                    written.write(value);
                }

                @Override
                public void flush() {
                    runHandshake();
                }
            });
            when(delegate.getInputStream()).thenReturn(new InputStream() {
                @Override
                public int read() {
                    return buffered.getAndSet(false) ? 7 : -1;
                }

                @Override
                public int read(byte[] buffer, int offset, int length) {
                    if (!buffered.getAndSet(false)) {
                        return -1;
                    }
                    buffer[offset] = 7;
                    return 1;
                }
            });
        }

        // The resumed handshake: the selector runs on this thread, then the session is installed with a buffered
        // application record.
        void runHandshake() {
            handshaking.set(Thread.currentThread());
            try {
                selector.run();
                current.set(resumed);
                buffered.set(true);
            } finally {
                handshaking.set(null);
                handshakeDone.countDown();
            }
        }
    }

    // A read after another thread shut the input down skips the handshake, as SunJSSE reports the end of the stream
    // then. A provider that ran a resumed handshake inside an unchecked flush() and buffered an application record
    // must not have that record returned: the peer is rejected here.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void readAfterAFlushAndAnInputShutdown_doesNotReturnDataOfAnUncheckedSession(boolean arrayRead) throws Exception {
        new HandshakingFlushProvider();
        reject = true;
        socket.getOutputStream().flush();
        when(delegate.isInputShutdown()).thenReturn(true);

        byte[] buffer = new byte[2];
        int value;
        try {
            value = arrayRead ? socket.getInputStream().read(buffer, 0, 2) : socket.getInputStream().read();
        } catch (SSLHandshakeException e) {
            value = -2;
        }

        assertNotEquals(arrayRead ? 1 : 7, value, "the read returned data of a session that was not checked");
        assertArrayEquals(new byte[2], buffer);
    }

    // The same read, when the provider negotiated a session by some other path that the socket did not check: the read
    // runs the check instead of reporting the end of the stream, and the rejected peer's data is not returned.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void readAfterAnInputShutdown_whenTheProviderHasAnUncheckedSession_checksIt(boolean arrayRead) throws Exception {
        HandshakingFlushProvider provider = new HandshakingFlushProvider();
        provider.current.set(provider.resumed);
        provider.buffered.set(true);
        reject = true;
        when(delegate.isInputShutdown()).thenReturn(true);
        InputStream input = socket.getInputStream();
        byte[] buffer = new byte[2];

        assertThrows(SSLHandshakeException.class,
                () -> {
                    if (arrayRead) {
                        input.read(buffer, 0, 2);
                    } else {
                        input.read();
                    }
                });

        assertEquals(1, checks, "the session the provider negotiated was not checked");
        assertTrue(provider.buffered.get(), "the provider was read for a rejected peer");
        assertArrayEquals(new byte[2], buffer);
    }

    // An ALPN selector that looks the session up runs on the handshaking thread, inside the provider. A handshake
    // run inside a flush() before the first check must not deadlock on it, and the selector gets no peer.
    @Test
    void selectorThatLooksTheSessionUp_duringAFlushBeforeTheFirstCheck_doesNotDeadlock() throws Exception {
        HandshakingFlushProvider provider = new HandshakingFlushProvider();
        AtomicReference<Object> seen = new AtomicReference<>("not called");
        provider.selector = () -> {
            try {
                seen.set(socket.getSession().getPeerCertificates());
            } catch (SSLPeerUnverifiedException e) {
                seen.set(e);
            }
        };
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<?> flush = threads.submit(() -> {
                socket.getOutputStream().flush();
                return null;
            });

            flush.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            assertFalse(seen.get() instanceof java.security.cert.Certificate[], "the selector got the peer");
        } finally {
            provider.handshakeDone.countDown();
            threads.shutdownNow();
        }
    }

    // Once the peer was validated, a flush keeps its check: a session the provider installed since is checked before
    // the provider's flush, and a rejection fails the flush.
    @Test
    void flushAfterTheProviderInstalledARejectedSession_failsBeforeTheProvidersFlush() throws Exception {
        AtomicInteger flushes = new AtomicInteger();
        when(delegate.getOutputStream()).thenReturn(new OutputStream() {
            @Override
            public void write(int value) {
            }

            @Override
            public void flush() {
                flushes.incrementAndGet();
            }
        });
        socket.startHandshake();
        SSLSession rejected = renegotiatedSession();
        rejectedLeaf = (X509Certificate) rejected.getPeerCertificates()[0];
        when(delegate.getSession()).thenReturn(rejected);

        assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().flush());

        assertEquals(0, flushes.get(), "the provider was flushed for a rejected peer");
    }

    // An explicit recheck rejects a session that was accepted before, and invalidating that session throws an Error.
    // The rejection is recorded all the same: every later write fails before it reaches the provider.
    @Test
    void recheckRejection_isRecordedEvenIfInvalidatingTheSessionThrowsAnError() throws Exception {
        socket.startHandshake();
        doThrow(new AssertionError("invalidate")).when(session).invalidate();
        reject = true;

        Throwable recheck = assertThrows(Throwable.class, socket::startHandshake);

        assertTrue(recheck instanceof SSLHandshakeException, recheck.toString());
        assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(1));
        assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(new byte[]{1, 2}, 0, 2));
        assertEquals(0, written.size(), "a write reached the provider after the rejection");
        assertThrows(SSLPeerUnverifiedException.class, () -> socket.getSession().getPeerCertificates());
    }

    private enum DataOperation { WRITE, WRITE_ARRAY, READ, READ_ARRAY }

    // A write or a read starts the handshake and goes on once its check passed. The listener then runs, on its own
    // thread, and once that operation has returned has the peer rejected. From then on every operation fails with
    // the rejection, and the socket itself keeps the provider's stream out of it: it does not rely on the provider's
    // closed socket to refuse. (A rejection while the operation is still running can fail that operation too.)
    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(DataOperation.class)
    void dataOperationAfterAListenerHadThePeerRejected_failsWithoutReachingTheProvidersStream(DataOperation operation)
            throws Exception {
        providerCallsListenersInsideStartHandshake();
        AtomicInteger streamCalls = new AtomicInteger();
        when(delegate.getOutputStream()).thenReturn(new OutputStream() {
            @Override
            public void write(int value) {
                streamCalls.incrementAndGet();
            }

            @Override
            public void write(byte[] buffer, int offset, int length) {
                streamCalls.incrementAndGet();
            }
        });
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                streamCalls.incrementAndGet();
                return 7;
            }

            @Override
            public int read(byte[] buffer, int offset, int length) {
                streamCalls.incrementAndGet();
                buffer[offset] = 7;
                return 1;
            }
        });
        CountDownLatch rejected = new CountDownLatch(1);
        CountDownLatch firstReturned = new CountDownLatch(1);
        socket.addHandshakeCompletedListener(event -> {
            try {
                firstReturned.await(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            reject = true;
            try {
                socket.startHandshake();
            } catch (IOException e) {
                rejected.countDown();
            }
        });
        byte[] buffer = new byte[2];
        DataOperationCall call = () -> {
            switch (operation) {
                case WRITE:
                    socket.getOutputStream().write(1);
                    break;
                case WRITE_ARRAY:
                    socket.getOutputStream().write(new byte[]{1, 2}, 0, 2);
                    break;
                case READ:
                    socket.getInputStream().read();
                    break;
                default:
                    socket.getInputStream().read(buffer, 0, 2);
            }
        };

        call.run();
        firstReturned.countDown();
        assertTrue(rejected.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "the listener's recheck did not reject");
        awaitDelivery();
        int callsBefore = streamCalls.get();
        Arrays.fill(buffer, (byte) 0);

        assertThrows(SSLHandshakeException.class, call::run);
        assertEquals(callsBefore, streamCalls.get(), "the provider's stream was used for a rejected peer");
        assertArrayEquals(new byte[2], buffer);
    }

    private interface DataOperationCall {
        void run() throws IOException;
    }

    // A handshake that a write starts runs inside the socket's handshake lock, twice over: the write takes it, and
    // so does the handshake. The listener is called only once the thread has let go of the lock altogether: here it
    // waits for another thread's getSession(), which needs that lock.
    @Test
    void listenerOfAHandshakeStartedByAWrite_runsOnceTheHandshakeLockIsFullyReleased() throws Exception {
        providerCallsListenersInsideStartHandshake();
        ExecutorService other = daemonThread();
        AtomicReference<Object> seenByOtherThread = new AtomicReference<>("not called");
        socket.addHandshakeCompletedListener(event -> {
            try {
                seenByOtherThread.set(other.submit(() -> socket.getSession()).get(3, TimeUnit.SECONDS));
            } catch (Exception e) {
                seenByOtherThread.set(e);
            }
        });
        try {
            socket.getOutputStream().write(1);

            awaitDelivery();
            assertSame(session, seenByOtherThread.get(), "the listener ran while its thread held the handshake lock");
        } finally {
            other.shutdownNow();
        }
    }

    // The same for the read lock. The provider reports a handshake to the listener inside a read. When the read
    // returns from the provider, another thread is checking the peer again, and the reader waits for that check.
    // Once it is over, the reader still holds the read lock, and the event keeps waiting until the read has
    // finished: the listener waits for a read on another thread.
    @Test
    void listenerCalledInsideARead_thatThenWaitsForACheck_runsOnceTheReadLockIsReleased() throws Exception {
        socket.startHandshake();
        AtomicReference<Thread> reader = new AtomicReference<>();
        CountDownLatch readerInside = new CountDownLatch(1);
        CountDownLatch releaseRead = new CountDownLatch(1);
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() throws IOException {
                if (Thread.currentThread() == reader.get()) {
                    completeHandshake();
                    readerInside.countDown();
                    await(releaseRead);
                    return 1;
                }
                return 2;
            }
        });
        InputStream input = socket.getInputStream();
        ExecutorService other = daemonThread();
        AtomicInteger readByOtherThread = new AtomicInteger(-2);
        socket.addHandshakeCompletedListener(event -> {
            try {
                readByOtherThread.set(other.submit(() -> input.read()).get(3, TimeUnit.SECONDS));
            } catch (Exception e) {
                readByOtherThread.set(-3);
            }
        });
        ExecutorService threads = Executors.newFixedThreadPool(2, runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        });
        try {
            Future<Integer> read = threads.submit(() -> {
                reader.set(Thread.currentThread());
                return input.read();
            });
            assertTrue(readerInside.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            holdCheck = true;
            Future<?> recheck = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertTrue(checkEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            releaseRead.countDown();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
            while (reader.get().getState() != Thread.State.WAITING && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(Thread.State.WAITING, reader.get().getState(), "the reader does not wait for the check");
            releaseCheck.countDown();

            recheck.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            assertEquals(1, read.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            awaitDelivery();
            assertEquals(2, readByOtherThread.get(), "the listener ran while its thread held the read lock");
        } finally {
            releaseRead.countDown();
            releaseCheck.countDown();
            threads.shutdownNow();
            other.shutdownNow();
        }
    }

    // The provider reports a handshake inside a read, and that same read then installs another session, which passes
    // the check. The listener, called on a thread of its own, may run before or after the read checked the new
    // session: it receives a session that passed the check either way, and is called once.
    @Test
    void eventReportedInsideAReadThatInstallsAnotherSession_carriesACheckedSession() throws Exception {
        socket.startHandshake();
        SSLSession renegotiated = renegotiatedSession();
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                completeHandshake();
                current.set(renegotiated);
                return 1;
            }
        });
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        assertEquals(1, socket.getInputStream().read());

        listener.await(1);
        awaitDelivery();
        assertEquals(2, checks, "the installed session was not checked");
        assertEquals(1, listener.events.size());
        SSLSession delivered = listener.events.get(0).getSession();
        assertTrue(delivered == session || delivered == renegotiated,
                "the listener got a session that was not checked");
        assertSame(renegotiated, socket.getSession());
    }

    // The provider reports a handshake inside a read. The listener runs on a thread of its own, as with SunJSSE, and
    // does not wait for the reader, which is still inside the provider's read.
    @Test
    void eventReportedInsideARead_isDeliveredOnAThreadOfItsOwn_withoutWaitingForTheRead() throws Exception {
        socket.startHandshake();
        CountDownLatch releaseRead = new CountDownLatch(1);
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() throws IOException {
                completeHandshake();
                await(releaseRead);
                return 1;
            }
        });
        InputStream input = socket.getInputStream();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        AtomicReference<Thread> readerThread = new AtomicReference<>();
        ExecutorService reader = daemonThread();
        try {
            Future<Integer> read = reader.submit(() -> {
                readerThread.set(Thread.currentThread());
                return input.read();
            });

            listener.await(1);
            assertFalse(read.isDone(), "the read returned before the listener ran");
            assertNotSame(readerThread.get(), listener.threads.get(0));
            assertSame(session, listener.events.get(0).getSession());

            releaseRead.countDown();
            assertEquals(1, read.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
        } finally {
            releaseRead.countDown();
            reader.shutdownNow();
        }
    }

    private InputStream input() throws IOException {
        return socket.getInputStream();
    }

    // A provider may call a listener on the thread that reads, inside its read. The listener runs once that read
    // has let other readers in: here it waits for a read on another thread.
    @Test
    void listenerCalledInsideTheProviderRead_runsAfterTheReadReleasedTheSocket() throws Exception {
        socket.startHandshake();
        AtomicBoolean fired = new AtomicBoolean();
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                if (fired.compareAndSet(false, true)) {
                    completeHandshake();
                    return 1;
                }
                return 2;
            }
        });
        InputStream input = socket.getInputStream();
        ExecutorService other = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable);
            thread.setDaemon(true);
            return thread;
        });
        AtomicInteger readByOtherThread = new AtomicInteger(-2);
        socket.addHandshakeCompletedListener(event -> {
            try {
                readByOtherThread.set(other.submit(() -> input.read()).get(5, TimeUnit.SECONDS));
            } catch (Exception e) {
                readByOtherThread.set(-3);
            }
        });
        try {
            assertEquals(1, input.read());
            awaitDelivery();
            assertEquals(2, readByOtherThread.get(), "the listener ran while its thread kept other readers out");
        } finally {
            other.shutdownNow();
        }
    }

    // A server that asks for client authentication by renegotiation. SunJSSE only requests the renegotiation in
    // startHandshake() and keeps the anonymous session, which was accepted under the requirement of its handshake.
    @Test
    void recheckOfTheSameAnonymousSession_afterRequiringClientAuthentication_keepsTheConnection() throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        socket.setUseClientMode(false);
        when(session.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        socket.startHandshake();

        when(delegate.getNeedClientAuth()).thenReturn(true);
        socket.setNeedClientAuth(true);
        socket.startHandshake();

        verify(delegate, never()).close();
        assertEquals(1, socket.getInputStream().read());
    }

    @Test
    void newAnonymousSession_whenClientAuthenticationIsRequired_isRejected() throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        socket.setUseClientMode(false);
        when(session.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        socket.startHandshake();

        when(delegate.getNeedClientAuth()).thenReturn(true);
        socket.setNeedClientAuth(true);
        SSLSession renegotiated = mock(SSLSession.class);
        when(renegotiated.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        when(delegate.getSession()).thenReturn(renegotiated);

        assertThrows(SSLHandshakeException.class, socket::startHandshake);
        verify(delegate).close();
    }

    // On JDK 8 and 11 SunJSSE's getters wait for a lock that its reading thread holds while it calls an ALPN selector,
    // and the selector may look the session up, which waits for the check. So the check asks the provider for
    // neither its client mode nor its client authentication requirement: the socket keeps both.
    @Test
    void check_doesNotAskTheProviderForItsModes() throws Exception {
        clearInvocations(delegate);

        socket.startHandshake();
        socket.startHandshake();
        SSLSession renegotiated = renegotiatedSession();
        when(delegate.getSession()).thenReturn(renegotiated);
        socket.getOutputStream().write(1);

        assertEquals(3, checks);
        verify(delegate, never()).getUseClientMode();
        verify(delegate, never()).getNeedClientAuth();
    }

    // The requirement can be set through the parameters as well as through its setter.
    @Test
    void clientAuthenticationRequiredThroughTheParameters_appliesToTheNextSession() throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        socket.setUseClientMode(false);
        when(session.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        socket.startHandshake();
        SSLParameters parameters = new SSLParameters();
        parameters.setNeedClientAuth(true);
        when(delegate.getNeedClientAuth()).thenReturn(true);

        socket.setSSLParameters(parameters);
        SSLSession renegotiated = mock(SSLSession.class);
        when(renegotiated.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        when(delegate.getSession()).thenReturn(renegotiated);

        verify(delegate).setSSLParameters(parameters);
        assertThrows(SSLHandshakeException.class, socket::startHandshake);
    }

    // Two setters overlap: the first reads the requirement back from the provider, and is held before it records it,
    // while the second sets and records another one. The socket must end with the provider's final requirement.
    @Test
    void overlappingSetters_leaveTheProvidersFinalClientAuthenticationRequirement() throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        AtomicBoolean providerNeed = new AtomicBoolean();
        doAnswer(invocation -> {
            providerNeed.set(invocation.getArgument(0));
            return null;
        }).when(delegate).setNeedClientAuth(anyBoolean());
        CountDownLatch firstRead = new CountDownLatch(1);
        CountDownLatch releaseFirst = new CountDownLatch(1);
        AtomicBoolean holdNextRead = new AtomicBoolean();
        when(delegate.getNeedClientAuth()).thenAnswer(invocation -> {
            boolean value = providerNeed.get();
            if (holdNextRead.getAndSet(false)) {
                firstRead.countDown();
                releaseFirst.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
            }
            return value;
        });
        RevalidatingSslSocket server =
                new RevalidatingSslSocket(delegate, SSLContext.getDefault(), new PeerRevalidator(trustManager));
        when(session.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            holdNextRead.set(true);
            Future<?> first = threads.submit(() -> server.setNeedClientAuth(true));
            assertTrue(firstRead.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            Future<?> second = threads.submit(() -> server.setNeedClientAuth(false));
            try {
                second.get(500, TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.TimeoutException e) {
                // A design that serializes the setters waits for the first one here.
            }
            releaseFirst.countDown();
            first.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            second.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);

            assertFalse(providerNeed.get());
            server.startHandshake();
            assertEquals(1, server.getInputStream().read(),
                    "the anonymous client was checked against a stale requirement");
        } finally {
            releaseFirst.countDown();
            threads.shutdownNow();
        }
    }

    // setWantClientAuth changes the client authentication requirement too: SunJSSE clears it. The socket reads it back,
    // as after the other setters, and an anonymous client is then accepted.
    @Test
    void wantingClientAuthenticationInsteadOfRequiringIt_appliesToTheNextSession() throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        AtomicBoolean providerNeed = new AtomicBoolean(true);
        when(delegate.getNeedClientAuth()).thenAnswer(invocation -> providerNeed.get());
        doAnswer(invocation -> {
            providerNeed.set(false);
            return null;
        }).when(delegate).setWantClientAuth(anyBoolean());
        when(session.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        RevalidatingSslSocket server =
                new RevalidatingSslSocket(delegate, SSLContext.getDefault(), new PeerRevalidator(trustManager));

        server.setWantClientAuth(true);
        server.startHandshake();

        assertEquals(1, server.getInputStream().read(), "the anonymous client was checked against a requirement "
                + "the provider no longer has");
    }

    // A socket from accept() is in server mode, with the listener's requirement, before anything is set on it.
    @Test
    void modesOfTheProviderSocketWhenItIsWrapped_applyToItsFirstCheck() throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        when(delegate.getNeedClientAuth()).thenReturn(true);
        when(session.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        RevalidatingSslSocket accepted =
                new RevalidatingSslSocket(delegate, SSLContext.getDefault(), new PeerRevalidator(trustManager));

        assertThrows(SSLHandshakeException.class, accepted::startHandshake);
    }

    // A server that does not require client authentication accepts an anonymous client.
    @Test
    void anonymousClient_ofAServerThatDoesNotRequireClientAuthentication_isAccepted() throws Exception {
        when(delegate.getUseClientMode()).thenReturn(false);
        when(session.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("peer not authenticated"));
        RevalidatingSslSocket accepted =
                new RevalidatingSslSocket(delegate, SSLContext.getDefault(), new PeerRevalidator(trustManager));

        accepted.startHandshake();

        assertEquals(1, accepted.getInputStream().read());
    }

    // As with SunJSSE, a socket closed before its first handshake reads as the end of the stream.
    @Test
    void socketClosedBeforeItsFirstHandshake_readsAsEndOfStream() throws Exception {
        InputStream input = socket.getInputStream();
        // As SunJSSE reports for a socket that never negotiated: its null session.
        SSLSession noSession = mock(SSLSession.class);
        when(noSession.getCipherSuite()).thenReturn("SSL_NULL_WITH_NULL_NULL");
        when(delegate.getSession()).thenReturn(noSession);
        when(delegate.isClosed()).thenReturn(true);
        when(delegate.getInputStream()).thenReturn(new ByteArrayInputStream(new byte[0]));
        doThrow(new java.net.SocketException("Socket is closed")).when(delegate).startHandshake();
        InputStream closedInput = socket.getInputStream();

        assertEquals(-1, closedInput.read());
        assertEquals(-1, closedInput.read(new byte[4], 0, 4));
        assertEquals(0, closedInput.skip(1));
        verify(delegate, never()).startHandshake();
    }

    @Test
    void streamsOfARejectedSocket_reportTheRejection() throws IOException {
        reject = true;
        assertThrows(SSLHandshakeException.class, socket::startHandshake);

        SSLHandshakeException failure = assertThrows(SSLHandshakeException.class, socket::getInputStream);
        assertTrue(failure.getCause() instanceof SSLHandshakeException);
    }

    // Whatever makes the check after a read fail, the read clears what it put in the caller's buffer. Here the
    // provider's getSession() fails once the read installed a new session.
    @Test
    void readWhoseCheckFailsWithAnUncheckedException_clearsTheCallersBuffer() throws Exception {
        AtomicBoolean installed = new AtomicBoolean();
        when(delegate.getSession()).thenAnswer(invocation -> {
            if (installed.get()) {
                throw new IllegalStateException("the provider cannot report its session");
            }
            return session;
        });
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                throw new UnsupportedOperationException();
            }

            @Override
            public int read(byte[] buffer, int offset, int length) {
                Arrays.fill(buffer, offset, offset + length, (byte) 7);
                installed.set(true);
                return length;
            }
        });
        socket.startHandshake();
        byte[] buffer = new byte[4];

        assertThrows(IllegalStateException.class, () -> socket.getInputStream().read(buffer, 0, 4));
        assertArrayEquals(new byte[4], buffer, "the read left data in the caller's buffer");
    }

    // The read also clears the caller's buffer when the step between the provider's read and the check fails: here
    // the search for outdated client sessions, with an Error from the source of the current SVID.
    @Test
    void readWhoseSessionCleanupFails_clearsTheCallersBuffer() throws Exception {
        X509Certificate previousLeaf = mock(X509Certificate.class);
        X509Certificate currentLeaf = mock(X509Certificate.class);
        when(session.getLocalCertificates()).thenReturn(new Certificate[]{previousLeaf});
        SSLSessionContext cache = mock(SSLSessionContext.class);
        when(cache.getIds()).thenAnswer(invocation -> Collections.emptyEnumeration());
        AtomicBoolean sourceFails = new AtomicBoolean();
        RevalidatingSslSocket client = new RevalidatingSslSocket(delegate, SSLContext.getDefault(),
                new PeerRevalidator(trustManager, () -> {
                    if (sourceFails.get()) {
                        throw new AssertionError("the X.509 source failed");
                    }
                    return currentLeaf;
                }, cache));
        client.startHandshake();
        sourceFails.set(true);
        byte[] buffer = new byte[5];
        Arrays.fill(buffer, (byte) 9);

        assertThrows(AssertionError.class, () -> client.getInputStream().read(buffer, 1, 3));
        assertArrayEquals(new byte[]{9, 0, 0, 0, 9}, buffer, "the read left data in the caller's buffer");
    }

    // Another thread's check rejects the session that a read in progress receives its data under, and invalidating
    // that session takes time. The read returns from the provider meanwhile: its check after the read must see the
    // rejection, and not skip the check because the peer is no longer validated. Both read forms fail, and the
    // array read clears exactly what the provider returned into the caller's buffer.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void readThatReturnsWhileAnotherThreadRecordsTheRejection_failsWithIt(boolean arrayRead) throws Exception {
        X509Certificate currentLeaf = mock(X509Certificate.class);
        AtomicBoolean sourceFails = new AtomicBoolean();
        RevalidatingSslSocket client = new RevalidatingSslSocket(delegate, SSLContext.getDefault(),
                new PeerRevalidator(trustManager, () -> {
                    if (sourceFails.get()) {
                        throw new AssertionError("the X.509 source failed");
                    }
                    return currentLeaf;
                }, null));
        client.startHandshake();
        SSLSession rejected = renegotiatedSession();
        CountDownLatch invalidateEntered = new CountDownLatch(1);
        CountDownLatch releaseInvalidate = new CountDownLatch(1);
        doAnswer(invocation -> {
            invalidateEntered.countDown();
            releaseInvalidate.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
            return null;
        }).when(rejected).invalidate();
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        CountDownLatch readEntered = new CountDownLatch(1);
        CountDownLatch releaseRead = new CountDownLatch(1);
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() throws IOException {
                await();
                return 7;
            }

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                await();
                buffer[offset] = 7;
                buffer[offset + 1] = 7;
                return 2;
            }

            private void await() throws IOException {
                readEntered.countDown();
                try {
                    releaseRead.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    throw new java.io.InterruptedIOException();
                }
            }
        });
        InputStream input = client.getInputStream();
        byte[] buffer = new byte[6];
        Arrays.fill(buffer, (byte) 9);
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<Integer> read = threads.submit(() -> arrayRead ? input.read(buffer, 1, 3) : input.read());
            assertTrue(readEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            // The provider installs the session the data arrives under, and a write checks it: the check fails, and
            // the rejection invalidates the session.
            current.set(rejected);
            sourceFails.set(true);
            threads.submit(() -> {
                client.getOutputStream().write(1);
                return null;
            });
            assertTrue(invalidateEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));

            releaseRead.countDown();
            try {
                // Long enough for a read that skips its check to return; one that checks waits for the rejection.
                read.get(500, TimeUnit.MILLISECONDS);
            } catch (java.util.concurrent.TimeoutException | ExecutionException e) {
                // Decided below.
            }
            releaseInvalidate.countDown();
            ExecutionException failure =
                    assertThrows(ExecutionException.class, () -> read.get(TIMEOUT_SECONDS, TimeUnit.SECONDS),
                            "the read returned data of the rejected session");
            assertTrue(failure.getCause() instanceof SSLHandshakeException, failure.getCause().toString());
            if (arrayRead) {
                assertArrayEquals(new byte[]{9, 0, 0, 9, 9, 9}, buffer);
            }
            assertEquals(0, written.size(), "a write reached the provider for a rejected peer");
        } finally {
            releaseRead.countDown();
            releaseInvalidate.countDown();
            threads.shutdownNow();
        }
    }

    // A second reader waits for the read lock while the first read's check rejects the peer. The provider socket is not
    // closed yet: its close is held. When the second reader gets the lock, it must report the rejection instead of
    // reading from the provider.
    @ParameterizedTest
    @EnumSource(QueuedRead.class)
    void readerQueuedBehindARejectingRead_failsWithoutReadingFromTheProvider(QueuedRead queued) throws Exception {
        socket.startHandshake();
        SSLSession rejected = renegotiatedSession();
        rejectedLeaf = (X509Certificate) rejected.getPeerCertificates()[0];
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        CountDownLatch releaseClose = new CountDownLatch(1);
        doAnswer(invocation -> {
            releaseClose.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
            return null;
        }).when(delegate).close();
        CountDownLatch firstReadEntered = new CountDownLatch(1);
        CountDownLatch releaseFirstRead = new CountDownLatch(1);
        AtomicInteger providerReads = new AtomicInteger();
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() throws IOException {
                if (providerReads.incrementAndGet() == 1) {
                    firstReadEntered.countDown();
                    try {
                        releaseFirstRead.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        throw new java.io.InterruptedIOException();
                    }
                    current.set(rejected);
                }
                return 7;
            }

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                buffer[offset] = (byte) read();
                return 1;
            }
        });
        InputStream input = socket.getInputStream();
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<Integer> first = threads.submit(() -> input.read());
            assertTrue(firstReadEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            AtomicReference<Thread> secondThread = new AtomicReference<>();
            Future<Long> second = threads.submit(() -> {
                secondThread.set(Thread.currentThread());
                return queued.run(input);
            });
            awaitWaiting(secondThread);

            releaseFirstRead.countDown();
            ExecutionException firstFailure =
                    assertThrows(ExecutionException.class, () -> first.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertTrue(firstFailure.getCause() instanceof SSLHandshakeException, firstFailure.getCause().toString());
            ExecutionException secondFailure =
                    assertThrows(ExecutionException.class, () -> second.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertTrue(secondFailure.getCause() instanceof SSLHandshakeException, secondFailure.getCause().toString());
            assertEquals(1, providerReads.get(), "the queued reader read from the provider after the rejection");
        } finally {
            releaseFirstRead.countDown();
            releaseClose.countDown();
            threads.shutdownNow();
        }
    }

    private enum QueuedRead {
        READ, READ_ARRAY, SKIP;

        long run(InputStream input) throws IOException {
            switch (this) {
                case READ:
                    return input.read();
                case READ_ARRAY:
                    return input.read(new byte[4], 0, 4);
                default:
                    return input.skip(4);
            }
        }
    }

    // Waits, with a bound, until the thread is set and waits for a lock.
    private static void awaitWaiting(AtomicReference<Thread> thread) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
        while (thread.get() == null || thread.get().getState() != Thread.State.WAITING) {
            assertTrue(System.nanoTime() < deadline, "the thread did not wait");
            Thread.sleep(5);
        }
    }

    // A provider's skip reads until it has skipped enough, so one skip can discard data of several sessions. Here
    // the first byte arrives under a session that the trust manager rejects and the second under one it accepts:
    // the skip fails on the first, instead of checking only the session that is current when it ends.
    @Test
    void skipAcrossARejectedAndAnAcceptedSession_failsOnTheRejectedOne() throws Exception {
        SSLSession rejected = renegotiatedSession();
        SSLSession accepted = renegotiatedSession();
        rejectedLeaf = (X509Certificate) rejected.getPeerCertificates()[0];
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        AtomicInteger reads = new AtomicInteger();
        // InputStream.skip, which this stream inherits, reads until it has skipped the count, as SunJSSE does.
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                throw new UnsupportedOperationException();
            }

            @Override
            public int read(byte[] buffer, int offset, int length) {
                current.set(reads.getAndIncrement() == 0 ? rejected : accepted);
                buffer[offset] = 7;
                return 1;
            }
        });
        socket.startHandshake();

        assertThrows(SSLHandshakeException.class, () -> socket.getInputStream().skip(2));
        assertEquals(1, reads.get(), "data was read past the rejected session");
        verify(delegate).close();
    }

    // The contract of skip: the number of bytes skipped, which is smaller at the end of the stream.
    @Test
    void skip_returnsTheNumberOfBytesSkipped_andStopsAtTheEndOfTheStream() throws Exception {
        when(delegate.getInputStream()).thenReturn(new ByteArrayInputStream(new byte[5000]));
        InputStream input = socket.getInputStream();

        assertEquals(4096, input.skip(4096));
        assertEquals(904, input.skip(2000));
        assertEquals(0, input.skip(1));
        assertEquals(0, input.skip(0));
        assertEquals(0, input.skip(-1));
    }

    // Two threads read one socket. The first reader's read returns a byte that arrived under session B, which the
    // trust manager rejects. Before that reader checks the session, the second reader's read, already inside the
    // provider, installs session C, which the trust manager accepts. The byte of B must not be returned unchecked.
    // For both read methods: buffered streams and HTTP clients read through read(byte[], int, int).
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void secondReader_cannotReplaceTheSessionOfTheFirstReadersDataBeforeItsCheck(boolean arrayRead)
            throws Exception {
        SSLSession sessionB = renegotiatedSession();
        SSLSession sessionC = renegotiatedSession();
        rejectedLeaf = (X509Certificate) sessionB.getPeerCertificates()[0];
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        AtomicReference<Thread> secondReader = new AtomicReference<>();
        AtomicReference<Thread> gated = new AtomicReference<>();
        CountDownLatch secondReaderInside = new CountDownLatch(1);
        CountDownLatch releaseSecondReader = new CountDownLatch(1);
        CountDownLatch firstReaderAtCheck = new CountDownLatch(1);
        CountDownLatch releaseFirstReader = new CountDownLatch(1);
        when(delegate.getSession()).thenAnswer(invocation -> {
            // Holds the first reader between its return from the provider and its check.
            if (gated.compareAndSet(Thread.currentThread(), null)) {
                firstReaderAtCheck.countDown();
                releaseFirstReader.await(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            }
            return current.get();
        });
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() throws IOException {
                if (Thread.currentThread() == secondReader.get()) {
                    secondReaderInside.countDown();
                    await(releaseSecondReader);
                    current.set(sessionC);
                    return 9;
                }
                current.set(sessionB);
                gated.set(Thread.currentThread());
                return 7;
            }
        });
        socket.startHandshake();
        InputStream input = socket.getInputStream();
        ExecutorService readers = Executors.newFixedThreadPool(2);
        try {
            Future<Integer> second = readers.submit(() -> {
                secondReader.set(Thread.currentThread());
                return readOneByte(input, arrayRead);
            });
            assertTrue(secondReaderInside.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            Future<Integer> first = readers.submit(() -> readOneByte(input, arrayRead));

            // Without a lock between readers, the first reader reaches its check while the second is in the
            // provider. With one, the first reader waits for the second, and reads after it.
            boolean interleaved = firstReaderAtCheck.await(1, TimeUnit.SECONDS);
            releaseSecondReader.countDown();
            assertEquals(9, second.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            if (!interleaved) {
                assertTrue(firstReaderAtCheck.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            }
            releaseFirstReader.countDown();

            ExecutionException failure = assertThrows(ExecutionException.class,
                    () -> first.get(TIMEOUT_SECONDS, TimeUnit.SECONDS),
                    "the first reader returned data of a session that was never checked");
            assertTrue(failure.getCause() instanceof SSLHandshakeException, failure.getCause().toString());
            verify(delegate).close();
        } finally {
            releaseSecondReader.countDown();
            releaseFirstReader.countDown();
            readers.shutdownNow();
        }
    }

    private static void await(CountDownLatch latch) throws IOException {
        try {
            if (!latch.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                throw new IOException("the test did not release the read");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
    }

    // SunJSSE delivers each handshake event on a thread of its own. A later renegotiation can replace the event's
    // session before the event reaches the wrapper, and the check then covers the newer session only. The listener
    // is still called, with the session that passed the check: it is never handed the session of the event.
    @Test
    void eventOfASessionOtherThanTheCheckedOne_reachesTheListenerWithTheCheckedSession() throws Exception {
        socket.startHandshake();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        completeHandshake(renegotiatedSession());

        listener.await(1);
        assertSame(session, listener.events.get(0).getSession(),
                "the listener received a session that was not checked");
        assertSame(socket, listener.events.get(0).getSocket());
        assertEquals(1, checks);
        completeHandshake();
        listener.await(2);
        awaitDelivery();
        assertEquals(2, listener.events.size());
        assertSame(session, listener.events.get(1).getSession());
    }

    // Some providers hand the event another object for the session than getSession() returns, as Conscrypt's
    // file-descriptor socket does up to 2.5.2. The listener is called all the same, once, with the checked session:
    // whether the provider calls it inside the handshake, or on another thread afterwards.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void eventThatCarriesAnotherObjectForTheSession_reachesTheListenerOnce(boolean insideTheHandshake)
            throws Exception {
        SSLSession otherObject = renegotiatedSession();
        if (insideTheHandshake) {
            doAnswer(invocation -> {
                completeHandshake(otherObject);
                return null;
            }).when(delegate).startHandshake();
        }
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        socket.startHandshake();
        if (!insideTheHandshake) {
            completeHandshake(otherObject);
        }

        listener.await(1);
        awaitDelivery();
        assertEquals(1, listener.events.size(), "the listener was not called once");
        assertSame(session, listener.events.get(0).getSession());
        assertSame(socket, listener.events.get(0).getSocket());
        assertEquals(1, checks);
    }

    // The provider reports a handshake late: its session passed the check, and since then a read has installed
    // another session, which passed the check too. The listener is still called for the late event, and receives
    // the session that the socket uses now.
    @Test
    void lateEventOfASessionThatWasCheckedAndReplaced_reachesTheListenerWithTheCurrentSession() throws Exception {
        socket.startHandshake();
        SSLSession renegotiated = renegotiatedSession();
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                current.set(renegotiated);
                return 1;
            }
        });
        assertEquals(1, socket.getInputStream().read());
        assertEquals(2, checks);
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);

        completeHandshake(session);

        listener.await(1);
        awaitDelivery();
        assertEquals(1, listener.events.size(), "the event of a session that had passed the check was dropped");
        assertSame(renegotiated, listener.events.get(0).getSession());
    }

    // A renegotiation that completes inside a read, as an abbreviated TLS 1.2 renegotiation does without calling
    // the trust manager, installs a session that the check has not seen. The read returns its data only once the
    // session passed the check, and the data of a rejected session is cleared from the caller's buffer.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void sessionInstalledInsideARead_isCheckedBeforeTheReadReturnsItsData(boolean rejectPeer) throws Exception {
        SSLSession renegotiated = renegotiatedSession();
        SSLSession[] current = {session};
        when(delegate.getSession()).thenAnswer(invocation -> current[0]);
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                current[0] = renegotiated;
                return 7;
            }

            @Override
            public int read(byte[] buffer, int offset, int length) {
                current[0] = renegotiated;
                buffer[offset] = 7;
                return 1;
            }
        });
        socket.startHandshake();
        reject = rejectPeer;
        byte[] buffer = new byte[4];

        if (rejectPeer) {
            assertThrows(SSLHandshakeException.class, () -> socket.getInputStream().read(buffer, 0, 4));
            assertArrayEquals(new byte[4], buffer, "the data of the rejected session reached the caller");
            verify(delegate).close();
        } else {
            assertEquals(1, socket.getInputStream().read(buffer, 0, 4));
            assertEquals(7, buffer[0]);
            assertEquals(7, socket.getInputStream().read());
            assertSame(renegotiated, socket.getSession());
        }
        assertEquals(2, checks, "the installed session was not checked exactly once");
    }

    // Both write methods. The provider completes no handshake inside a SunJSSE write, so only a mock shows it.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void sessionInstalledInsideAWrite_isCheckedBeforeTheWriteReturns(boolean arrayWrite) throws Exception {
        SSLSession renegotiated = renegotiatedSession();
        SSLSession[] current = {session};
        when(delegate.getSession()).thenAnswer(invocation -> current[0]);
        when(delegate.getOutputStream()).thenReturn(new OutputStream() {
            @Override
            public void write(int value) {
                current[0] = renegotiated;
            }
        });
        socket.startHandshake();
        reject = true;

        OutputStream output = socket.getOutputStream();
        assertThrows(SSLHandshakeException.class, () -> {
            if (arrayWrite) {
                output.write(new byte[]{1, 2}, 0, 2);
            } else {
                output.write(1);
            }
        });
        verify(delegate).close();
        assertEquals(2, checks);
    }

    // The provider may report a renegotiation, or a caller may look the session up, before any I/O returns. Neither
    // sees a session that the check has not seen.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void sessionInstalledByTheProvider_isCheckedBeforeAListenerOrALookupSeesIt(boolean rejectPeer) throws Exception {
        SSLSession renegotiated = renegotiatedSession();
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        socket.startHandshake();
        completeHandshake();
        listener.await(1);
        reject = rejectPeer;

        when(delegate.getSession()).thenReturn(renegotiated);
        completeHandshake(renegotiated);
        awaitDelivery();

        assertEquals(2, checks);
        if (rejectPeer) {
            assertEquals(1, listener.events.size(), "the listener heard of a rejected session");
            assertNotSame(renegotiated, socket.getSession());
            verify(delegate).close();
        } else {
            assertEquals(2, listener.events.size());
            assertSame(renegotiated, listener.events.get(1).getSession());
            assertSame(renegotiated, socket.getSession());
        }
        assertEquals(2, checks);
    }

    // SunJSSE's close() can wait for a writer that is blocked because the peer does not read. A rejection is recorded
    // before the provider socket is closed, and the close runs once the rejecting thread holds no lock of the socket,
    // on a thread of its own: other threads see the rejection at once, and the rejecting call reports it without
    // waiting for the close. The close completes once the provider lets it, and its thread then ends.
    @ParameterizedTest
    @EnumSource(RejectingOperation.class)
    void rejection_isSeenAndReported_whileTheProvidersCloseWaits(RejectingOperation operation) throws Exception {
        socket.startHandshake();
        CountDownLatch closeEntered = new CountDownLatch(1);
        CountDownLatch releaseClose = new CountDownLatch(1);
        CountDownLatch closeReturned = new CountDownLatch(1);
        AtomicReference<Thread> closingThread = new AtomicReference<>();
        doAnswer(invocation -> {
            closingThread.set(Thread.currentThread());
            closeEntered.countDown();
            // Held past the bound of the rejecting call below; the test releases it in any case.
            releaseClose.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
            closeReturned.countDown();
            return null;
        }).when(delegate).close();
        SSLSession rejected = renegotiatedSession();
        rejectedLeaf = (X509Certificate) rejected.getPeerCertificates()[0];
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        when(delegate.getInputStream()).thenReturn(new InputStream() {
            @Override
            public int read() {
                current.set(rejected);
                return 7;
            }
        });
        InputStream input = socket.getInputStream();
        OutputStream output = socket.getOutputStream();
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            // The read installs the rejected session in the provider; the recheck finds it installed.
            Future<?> rejecting = threads.submit(() -> {
                if (operation == RejectingOperation.READ) {
                    return input.read();
                }
                current.set(rejected);
                socket.startHandshake();
                return null;
            });
            assertTrue(closeEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "the provider socket was not closed");

            SSLSession seen = threads.submit(socket::getSession).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            assertThrows(SSLPeerUnverifiedException.class, seen::getPeerCertificates);
            Future<?> write = threads.submit(() -> {
                output.write(1);
                return null;
            });
            ExecutionException writeFailure =
                    assertThrows(ExecutionException.class, () -> write.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertTrue(writeFailure.getCause() instanceof SSLHandshakeException, writeFailure.getCause().toString());
            assertEquals(0, written.size(), "a write reached the provider after the rejection");
            ExecutionException failure =
                    assertThrows(ExecutionException.class, () -> rejecting.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertTrue(failure.getCause() instanceof SSLHandshakeException, failure.getCause().toString());
            assertEquals(1, releaseClose.getCount(), "the rejection was reported only once the close was released");

            releaseClose.countDown();
            assertTrue(closeReturned.await(TIMEOUT_SECONDS, TimeUnit.SECONDS), "the provider's close did not return");
            closingThread.get().join(TimeUnit.SECONDS.toMillis(TIMEOUT_SECONDS));
            assertFalse(closingThread.get().isAlive(), "the thread that closed the provider socket did not end");
            verify(delegate).close();
        } finally {
            releaseClose.countDown();
            threads.shutdownNow();
        }
    }

    // getSession() checks the provider's session on entry and returns the session that passed that check. A session
    // the provider installs after the check, here by the time the check returns, has not been checked: it must not be
    // returned.
    @Test
    void sessionLookup_returnsTheSessionItChecked_notOneTheProviderInstalledAfterwards() throws Exception {
        SSLSession installedAfterwards = renegotiatedSession();
        when(delegate.getSession()).thenAnswer(invocation -> checks == 0 ? session : installedAfterwards);

        SSLSession seen = socket.getSession();

        assertEquals(1, checks);
        assertSame(session, seen, "the lookup returned a session that was not checked");
    }

    // Events the provider reported before the first check wait for it. If the socket closes before the check passes,
    // they are dropped, as the docs say: no listener runs after the close.
    @Test
    void eventsPendingBeforeTheFirstCheck_areNotDeliveredOnceTheSocketClosed() throws Exception {
        providerCallsListenersInsideStartHandshake();
        AtomicBoolean closed = new AtomicBoolean();
        doAnswer(invocation -> {
            closed.set(true);
            return null;
        }).when(delegate).close();
        when(delegate.isClosed()).thenAnswer(invocation -> closed.get());
        Recorder listener = new Recorder();
        socket.addHandshakeCompletedListener(listener);
        holdCheck = true;
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<?> handshake = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertTrue(checkEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            socket.close();

            releaseCheck.countDown();
            handshake.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            awaitDelivery();

            assertEquals(1, checks, "the check did not pass");
            assertTrue(listener.events.isEmpty(), "a listener ran after the socket was closed");
        } finally {
            releaseCheck.countDown();
            threads.shutdownNow();
        }
    }

    private enum RejectingOperation { READ, RECHECK }

    // A caller that closes the socket after its rejection, as try-with-resources does, must not block a second time on
    // the provider's close that the rejection already started and that waits for a silent peer.
    @Test
    void closeAfterARejection_doesNotCallTheProvidersCloseAgainWhileItRuns() throws Exception {
        socket.startHandshake();
        AtomicInteger closes = new AtomicInteger();
        CountDownLatch releaseClose = new CountDownLatch(1);
        doAnswer(invocation -> {
            closes.incrementAndGet();
            releaseClose.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
            return null;
        }).when(delegate).close();
        reject = true;
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<?> recheck = threads.submit(() -> {
                try (SSLSocket closing = socket) {
                    closing.startHandshake();
                }
                return null;
            });

            ExecutionException failure =
                    assertThrows(ExecutionException.class, () -> recheck.get(TIMEOUT_SECONDS, TimeUnit.SECONDS),
                            "closing the socket waited for the provider's close again");
            assertTrue(failure.getCause() instanceof SSLHandshakeException, failure.getCause().toString());
            assertEquals(1, closes.get());
        } finally {
            releaseClose.countDown();
            threads.shutdownNow();
        }
    }

    // Each rejected socket whose provider close waits for a silent peer holds a closing thread. Those threads come from
    // one small shared pool: the first rejections are reported promptly while their closes wait, and once the pool is
    // full a rejecting call closes the provider socket itself, as it would without the pool. The number of closing
    // threads never exceeds the bound, and they end once idle.
    @Test
    void closesAfterRejections_useABoundedPoolOfThreads() throws Exception {
        int bound = RevalidatingSslSocket.CLOSE_THREADS;
        CountDownLatch releaseCloses = new CountDownLatch(1);
        AtomicInteger closesEntered = new AtomicInteger();
        AtomicInteger mostClosingThreads = new AtomicInteger();
        ExecutorService threads = Executors.newCachedThreadPool();
        List<Future<?>> rejections = new ArrayList<>();
        try {
            for (int i = 0; i < bound + 2; i++) {
                SSLSocket provider = mock(SSLSocket.class);
                when(provider.getSession()).thenReturn(session);
                when(provider.getUseClientMode()).thenReturn(true);
                doAnswer(invocation -> {
                    closesEntered.incrementAndGet();
                    mostClosingThreads.accumulateAndGet(closingThreads(), Math::max);
                    releaseCloses.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
                    return null;
                }).when(provider).close();
                RevalidatingSslSocket rejected =
                        new RevalidatingSslSocket(provider, SSLContext.getDefault(), new PeerRevalidator(trustManager));
                reject = true;
                Future<?> rejection = threads.submit(() -> {
                    rejected.startHandshake();
                    return null;
                });
                rejections.add(rejection);
                if (i < bound) {
                    // A pool thread closes: the rejection is reported while the close waits.
                    ExecutionException failure = assertThrows(ExecutionException.class,
                            () -> rejection.get(TIMEOUT_SECONDS, TimeUnit.SECONDS), "socket " + i);
                    assertTrue(failure.getCause() instanceof SSLHandshakeException, failure.getCause().toString());
                }
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
            while (closesEntered.get() < bound + 2) {
                assertTrue(System.nanoTime() < deadline, "not every provider close started");
                Thread.sleep(5);
            }
            assertTrue(closingThreads() <= bound, "closing threads: " + closingThreads());
            for (int i = bound; i < bound + 2; i++) {
                assertFalse(rejections.get(i).isDone(), "with the pool full, the rejecting call closes itself");
            }

            releaseCloses.countDown();
            for (Future<?> rejection : rejections) {
                ExecutionException failure =
                        assertThrows(ExecutionException.class, () -> rejection.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
                assertTrue(failure.getCause() instanceof SSLHandshakeException, failure.getCause().toString());
            }
            assertTrue(mostClosingThreads.get() <= bound, "closing threads: " + mostClosingThreads.get());
            while (closingThreads() > 0) {
                assertTrue(System.nanoTime() < deadline + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS),
                        "idle closing threads did not end");
                Thread.sleep(20);
            }
        } finally {
            releaseCloses.countDown();
            threads.shutdownNow();
        }
    }

    private static int closingThreads() {
        int count = 0;
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.getName().startsWith("SPIFFE TLS close after a rejection") && thread.isAlive()) {
                count++;
            }
        }
        return count;
    }

    // The provider's handshake of an explicit recheck can wait for the peer: SunJSSE's has to write, and waits for a
    // writer that is blocked until the peer reads. The recheck checks the current session before that handshake, so
    // a peer that is no longer accepted is rejected at once, and a session the handshake installs after it. The
    // handshake lock is not held across that handshake, so another thread's session lookup does not wait for it.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void recheck_checksThePeerBeforeTheProvidersHandshake_andALookupDoesNotWaitForIt(boolean noLongerAccepted)
            throws Exception {
        socket.startHandshake();
        SSLSession renegotiated = renegotiatedSession();
        AtomicReference<SSLSession> current = new AtomicReference<>(session);
        when(delegate.getSession()).thenAnswer(invocation -> current.get());
        CountDownLatch providerEntered = new CountDownLatch(1);
        CountDownLatch releaseProvider = new CountDownLatch(1);
        doAnswer(invocation -> {
            providerEntered.countDown();
            releaseProvider.await(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            current.set(renegotiated);
            return null;
        }).when(delegate).startHandshake();
        reject = noLongerAccepted;
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<?> recheck = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });

            if (noLongerAccepted) {
                ExecutionException failure =
                        assertThrows(ExecutionException.class, () -> recheck.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
                assertTrue(failure.getCause() instanceof SSLHandshakeException, failure.getCause().toString());
                assertEquals(1, providerEntered.getCount(), "the provider's handshake ran for a rejected peer");
                SSLSession seen = threads.submit(socket::getSession).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
                assertThrows(SSLPeerUnverifiedException.class, seen::getPeerCertificates);
                verify(delegate).close();
            } else {
                assertTrue(providerEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
                assertEquals(2, checks, "the peer was not checked before the provider's handshake");
                SSLSession seen = threads.submit(socket::getSession).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
                assertSame(session, seen);
                threads.submit(() -> {
                    socket.getOutputStream().write(5);
                    return null;
                }).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
                assertFalse(recheck.isDone());

                releaseProvider.countDown();
                recheck.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
                assertEquals(3, checks, "the session the provider's handshake installed was not checked");
                assertSame(renegotiated, socket.getSession());
            }
        } finally {
            releaseProvider.countDown();
            threads.shutdownNow();
        }
    }

    // A recheck blocked in the provider's handshake, which the peer can delay, must not delay the check of a second
    // recheck: after the trust is revoked, the second rejects the peer at once, before the first is released.
    @Test
    void secondRecheck_rejectsAPeerNoLongerAccepted_whileTheFirstIsBlockedInTheProvider() throws Exception {
        socket.startHandshake();
        CountDownLatch providerEntered = new CountDownLatch(1);
        CountDownLatch releaseProvider = new CountDownLatch(1);
        doAnswer(invocation -> {
            providerEntered.countDown();
            releaseProvider.await(3 * TIMEOUT_SECONDS, TimeUnit.SECONDS);
            return null;
        }).when(delegate).startHandshake();
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<?> first = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertTrue(providerEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            reject = true;

            Future<?> second = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
            ExecutionException rejection =
                    assertThrows(ExecutionException.class, () -> second.get(TIMEOUT_SECONDS, TimeUnit.SECONDS),
                            "the second recheck waited for the first");
            assertTrue(rejection.getCause() instanceof SSLHandshakeException, rejection.getCause().toString());
            assertFalse(first.isDone());

            releaseProvider.countDown();
            ExecutionException firstFailure =
                    assertThrows(ExecutionException.class, () -> first.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            assertTrue(firstFailure.getCause() instanceof SSLHandshakeException, firstFailure.getCause().toString());
        } finally {
            releaseProvider.countDown();
            threads.shutdownNow();
        }
    }

    // Rechecks run one at a time, although the handshake lock is not held across the provider's handshake: a second
    // one waits for the first, then checks the peer itself.
    @Test
    void secondRecheck_waitsForTheFirst_andChecksAgain() throws Exception {
        socket.startHandshake();
        CountDownLatch providerEntered = new CountDownLatch(1);
        CountDownLatch releaseProvider = new CountDownLatch(1);
        AtomicInteger providerHandshakes = new AtomicInteger();
        doAnswer(invocation -> {
            if (providerHandshakes.incrementAndGet() == 1) {
                providerEntered.countDown();
                releaseProvider.await(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            }
            return null;
        }).when(delegate).startHandshake();
        ExecutorService threads = Executors.newCachedThreadPool();
        try {
            Future<?> first = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertTrue(providerEntered.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            Future<?> second = threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
            assertThrows(java.util.concurrent.TimeoutException.class,
                    () -> second.get(300, TimeUnit.MILLISECONDS), "the second recheck did not wait for the first");

            releaseProvider.countDown();
            first.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            second.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            assertEquals(2, providerHandshakes.get());
            assertEquals(3, checks);
        } finally {
            releaseProvider.countDown();
            threads.shutdownNow();
        }
    }

    private static SSLSession renegotiatedSession() throws SSLPeerUnverifiedException {
        SSLSession renegotiated = mock(SSLSession.class);
        when(renegotiated.getPeerCertificates()).thenReturn(new X509Certificate[]{mock(X509Certificate.class)});
        return renegotiated;
    }

    // A client whose session carries an outdated SVID searches its session cache when the handshake yields that
    // session, and once more when a read returns, after the session tickets that the server sends with its handshake.
    // Later reads do not search the cache again.
    @Test
    void staleClientSession_searchesTheSessionCacheOnlyUntilAReadReturns() throws Exception {
        X509Certificate previousLeaf = mock(X509Certificate.class);
        X509Certificate currentLeaf = mock(X509Certificate.class);
        when(session.getLocalCertificates()).thenReturn(new Certificate[]{previousLeaf});
        SSLSessionContext cache = mock(SSLSessionContext.class);
        int[] searches = {0};
        when(cache.getIds()).thenAnswer(invocation -> {
            searches[0]++;
            return Collections.emptyEnumeration();
        });
        RevalidatingSslSocket client = new RevalidatingSslSocket(delegate, SSLContext.getDefault(),
                new PeerRevalidator(trustManager, () -> currentLeaf, cache));

        client.startHandshake();
        assertEquals(1, searches[0]);
        InputStream input = client.getInputStream();
        assertEquals(1, input.read());
        assertEquals(2, searches[0]);
        assertEquals(2, input.read());
        assertEquals(1, input.skip(1));
        assertEquals(2, searches[0], "a later read searched the session cache again");
    }
}
