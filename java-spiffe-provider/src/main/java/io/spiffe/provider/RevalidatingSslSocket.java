package io.spiffe.provider;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketOption;
import java.nio.channels.SocketChannel;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiFunction;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * An {@link SSLSocket} that completes the handshake and validates the peer before application data is read or
 * written. A {@link HandshakeCompletedListener} cannot do this, because JSSE runs listeners on another thread
 * while data is exchanged.
 * <p>
 * Every method of {@link java.net.Socket} and {@link SSLSocket} must be delegated: the state inherited from them
 * belongs to an unused, unconnected socket.
 * <p>
 * Once validated, each explicit {@link #startHandshake()} validates the current session before it calls the delegate,
 * so a peer that is no longer accepted is rejected without waiting for the delegate's handshake, which the peer can
 * delay by not reading. When the delegate returns, a session it installed meanwhile is validated too. New application
 * I/O and session lookups wait for a check in progress, but not for the delegate's handshake of a recheck, which may
 * need that I/O to make progress. The delegate's handshakes of rechecks run one at a time, but a recheck validates the
 * session before it waits for another one, so it is not held off either. A rejection is recorded before the delegate is
 * closed, so other threads see it at once. The delegate is closed once no lock of this class is held, on one of four
 * threads shared by all sockets that the rejecting call waits for only briefly: SunJSSE's close waits for a writer that
 * is blocked until the peer reads. When all four are waiting, the rejecting call closes on its own thread and returns
 * only once its peer reads, so a thread that rechecks connections in turn can be held up by a peer with several
 * connections it does not read. {@link #close()} does not call the delegate's close again while that close runs. A
 * handshake that completes later, inside a read or a write, is checked when it installs a session other than the one
 * last checked, before the read returns its data and before the write returns: a TLS 1.2 renegotiation that resumes a
 * session does not call the trust manager. Reads are serialized up to that check, so it covers the session the data
 * arrived under, and a skip is a series of such reads. Writes are checked per writing thread: a write is not held back
 * while another thread's read completes a renegotiation, as writes stay free during a recheck.
 * <p>
 * A listener is called once for each handshake event that the provider reports, after the peer has passed the check,
 * and not once the peer has been rejected or the socket closed: events not yet delivered when the socket closes are
 * dropped. The cutoff is when delivery of an event starts: one whose listener call has started, or was about to start,
 * when close() was called can still be delivered just after close() returns. The event it receives carries the session
 * that passed the check most recently, read when the listener is called, and not the session of the provider's event.
 * So a listener never receives a session that has not passed the check, and no event is lost because a later handshake
 * was checked first, or because the provider's event carries another object for the session than {@code getSession()}
 * returns. Listeners are called on a thread of their own, as SunJSSE calls them, whichever thread the provider reports
 * the handshake on: never inside the provider, nor with a lock of this class held, so a listener can use the socket. An
 * exception or error from a listener is logged, and reaches no call on the socket.
 * <p>
 * A client socket drops a session from the session cache when the session carries a local certificate other than the
 * current SVID, see {@link PeerRevalidator#dropIfStale(SSLSession)}.
 */
final class RevalidatingSslSocket extends SSLSocket {

    private static final Logger log = Logger.getLogger(RevalidatingSslSocket.class.getName());

    private static final int SKIP_BUFFER_SIZE = 2048;
    // How long a call that rejected the peer waits for the provider's close before it reports the rejection. A close
    // that does not wait for the peer takes far less; one that waits for a blocked writer can take as long as the peer
    // likes.
    private static final long CLOSE_WAIT_MILLIS = 100;
    // The most threads that close provider sockets after rejections, for all sockets. A provider's close that waits
    // for a silent peer holds its thread for as long as the peer likes, so the threads are bounded: rejections are
    // rare and an unblocked close takes milliseconds, so a few cover it, and a set of silent peers cannot pin more
    // than this many threads. When all are busy, the rejecting call closes the provider socket itself.
    static final int CLOSE_THREADS = 4;
    private static final ThreadPoolExecutor CLOSERS = closers();

    private final SSLSocket delegate;
    private final SSLContext context;
    private final PeerRevalidator revalidator;
    // One adapter per registered listener. As in SunJSSE, listeners are matched with equals and hashCode, and
    // registering an equal listener again changes nothing.
    private final Map<HandshakeCompletedListener, HandshakeCompletedListener> listeners = new HashMap<>();
    // A lock, not a monitor: the handshake blocks on network I/O while it is held, and a monitor held across blocking
    // I/O pins the carrier thread of a virtual thread on JDK 21 to 23.
    private final ReentrantLock handshakeLock = new ReentrantLock();
    // Held by a reader from before the provider's read until the check of the session that read may have installed,
    // so that another reader cannot complete a later handshake in between: the check would then cover that later
    // session instead of the one the data arrived under. The providers let one thread at a time read anyway. A lock,
    // not a monitor, for the same reason as handshakeLock.
    private final ReentrantLock readLock = new ReentrantLock();
    // Held by an explicit recheck from the provider's handshake to its last check, so that the provider's handshakes
    // of rechecks run one at a time. handshakeLock is not held across that handshake: it can wait for the peer, and
    // session lookups, checks and new I/O must not. A lock, not a monitor, for the same reason as handshakeLock.
    private final ReentrantLock recheckLock = new ReentrantLock();
    // Set while the check, or the first handshake and its check, runs. New I/O waits for it.
    private volatile boolean handshakeInProgress;
    private volatile boolean validated;
    private volatile SSLHandshakeException failure;
    // The thread that recorded the rejection, until it has closed the provider socket.
    private volatile Thread closingThread;
    // Set while the provider socket is closed after a rejection. close() does not call the provider's close again
    // meanwhile: it can wait for a silent peer.
    private volatile boolean closingAfterRejection;
    // Set on a client whose session carries a local certificate other than the current SVID, until a read returns.
    // That read drops the session again: a TLS 1.3 NewSessionTicket, which a server sends before its application data,
    // caches the session again.
    private volatile boolean staleLocalIdentity;
    // The session that last passed the check, and the client authentication requirement it passed. Written with
    // handshakeLock held; I/O compares the current session with it without the lock.
    private volatile SSLSession checkedSession;
    private boolean checkedNeedClientAuth;
    // The provider's client mode and client authentication requirement, read when the socket is wrapped and after each
    // call that can change them, packed into one value so that the check reads both from the same read. The check
    // reads these instead of asking the provider: on JDK 8 and 11 SunJSSE's getters take a lock that its reading
    // thread holds while it calls an ALPN selector, and a selector may look up the session, which waits for the check.
    private volatile int modes;
    // Numbers the reads of the modes. A read records its values only if no later read has recorded its own: the
    // latest read started after the latest change, so the socket ends with the provider's final values. No lock is
    // held while the provider is asked: a setter can wait for the provider's lock, which its reading thread holds while
    // it calls an ALPN selector, and the selector may call a setter too.
    private final AtomicLong modeReads = new AtomicLong();
    private long recordedModeRead; // guarded by modeReads
    // The listeners of the handshake events that the provider reported and that are still to be delivered, one entry
    // for each event, in the order the provider reported them. Guarded by itself.
    private final ArrayDeque<HandshakeCompletedListener> pendingEvents = new ArrayDeque<>();
    // Whether a thread delivers this socket's pending events. Guarded by pendingEvents.
    private boolean delivering;
    // The view returned for the current handshake session, so that callers get the same object during a handshake.
    private volatile UnverifiedSession handshakeView;

    RevalidatingSslSocket(final SSLSocket delegate, final SSLContext context, final PeerRevalidator revalidator) {
        this.delegate = delegate;
        this.context = context;
        this.revalidator = revalidator;
        readModes();
    }

    // No queue: a close either gets a thread at once or runs on the rejecting thread. Idle threads end after a second.
    private static ThreadPoolExecutor closers() {
        return new ThreadPoolExecutor(0, CLOSE_THREADS, 1, TimeUnit.SECONDS, new SynchronousQueue<>(), runnable -> {
            final Thread thread = new Thread(runnable, "SPIFFE TLS close after a rejection");
            thread.setDaemon(true);
            return thread;
        });
    }

    private static final int CLIENT_MODE = 1;
    private static final int NEED_CLIENT_AUTH = 2;

    // Called with no lock of this socket held.
    private void readModes() {
        final long read = modeReads.incrementAndGet();
        final int values = (delegate.getUseClientMode() ? CLIENT_MODE : 0)
                | (delegate.getNeedClientAuth() ? NEED_CLIENT_AUTH : 0);
        synchronized (modeReads) {
            if (read > recordedModeRead) {
                recordedModeRead = read;
                modes = values;
            }
        }
    }

    @Override
    public void startHandshake() throws IOException {
        if (recheckLock.isHeldByCurrentThread()) {
            // Called inside the provider's handshake of a recheck on this thread, by a callback of the provider.
            throw new SSLHandshakeException("TLS handshake or peer validation is already in progress");
        }
        handshakeLock.lock();
        try {
            rethrowFailure();
            if (handshakeInProgress) {
                throw new SSLHandshakeException("TLS handshake or peer validation is already in progress");
            }
            if (!validated) {
                handshakeInProgress = true;
                try {
                    delegate.startHandshake();
                    validatePeer();
                } finally {
                    handshakeInProgress = false;
                }
                return;
            }
        } finally {
            handshakeLock.unlock();
            closeAfterRejection();
        }
        recheck();
    }

    /**
     * An explicit recheck of a socket whose peer was validated. The current session is checked first, before the
     * provider's handshake, so a peer that is no longer accepted is rejected without waiting for that handshake:
     * SunJSSE's has to write, and waits for a writer that is blocked until the peer reads, which the peer decides.
     * When the provider returns, a session it installed meanwhile is checked too. handshakeLock is not held across the
     * provider's handshake, so session lookups, the checks of other threads and new I/O do not wait for it: the
     * provider's handshake may need that I/O to make progress. A handshake that completes later, inside a read or a
     * write, is checked there. The first check runs before recheckLock, so a recheck that waits for another one
     * blocked in the provider's handshake still checks the peer at once. The provider's handshakes of rechecks run one
     * at a time, under recheckLock.
     */
    private void recheck() throws IOException {
        checkSession(true);
        recheckLock.lock();
        try {
            delegate.startHandshake();
            checkSession(false);
        } finally {
            recheckLock.unlock();
        }
    }

    // Checks the provider's current session, if it is not the session checked last or if asked to, unless the peer has
    // been rejected meanwhile.
    private void checkSession(final boolean evenIfChecked) throws IOException {
        handshakeLock.lock();
        try {
            rethrowFailure();
            if (evenIfChecked || delegate.getSession() != checkedSession) {
                checkInstalledSession();
            }
        } finally {
            handshakeLock.unlock();
            closeAfterRejection();
        }
    }

    // Called with handshakeLock held, after the delegate handshake call succeeds.
    private void validatePeer() throws SSLHandshakeException {
        SSLSession session = null;
        try {
            session = delegate.getSession();
            final int modes = this.modes;
            final boolean clientMode = (modes & CLIENT_MODE) != 0;
            if (clientMode) {
                staleLocalIdentity = revalidator.dropIfStale(session);
            }
            // A session is checked against the client authentication requirement of its handshake. A server that
            // requires it later and calls startHandshake() still has the anonymous session it accepted: SunJSSE only
            // requests the renegotiation, which completes in a later read and calls the trust manager.
            final boolean needClientAuth =
                    session == checkedSession ? checkedNeedClientAuth : (modes & NEED_CLIENT_AUTH) != 0;
            revalidator.validate(session, clientMode, needClientAuth);
            checkedSession = session;
            checkedNeedClientAuth = needClientAuth;
            validated = true;
        } catch (Throwable t) {
            // Any failure, Errors included, is a permanent rejection. It is recorded before anything that can throw or
            // wait, such as invalidating the session, and published before validated is cleared: a read in afterIo()
            // that sees the peer no longer validated also sees the rejection, and does not skip its check.
            final SSLHandshakeException e = PeerRevalidator.rejectionOf(session, t);
            closingThread = Thread.currentThread();
            failure = e;
            validated = false;
            discardPendingEvents();
            revalidator.invalidateRejected(session, t, e);
            throw e;
        }
        startDelivery();
    }

    /**
     * Closes the provider socket after this thread recorded a rejection, once it holds no lock of this socket. Called
     * where the calls on this socket release their locks. The provider's close can wait: SunJSSE's waits for a writer
     * that is blocked until the peer reads, for as long as the peer likes. So the close runs on a thread of a small
     * shared pool, and this thread waits for it only for {@link #CLOSE_WAIT_MILLIS}: usually the socket is closed when
     * the rejection reaches the caller, and behind a blocked writer the caller gets the rejection all the same, while
     * the close completes once the writer is released. When the pool has no free thread, this thread closes. The
     * rejection is recorded before, so every operation on this socket fails meanwhile, and only the thread that
     * recorded it closes, so a thread that only sees the rejection does not wait for the close.
     */
    private void closeAfterRejection() {
        if (closingThread != Thread.currentThread()
                || handshakeLock.isHeldByCurrentThread() || readLock.isHeldByCurrentThread()) {
            return;
        }
        closingThread = null;
        final SSLHandshakeException rejection = failure;
        final Runnable close = () -> {
            try {
                delegate.close();
            } catch (Throwable closeFailure) {
                rejection.addSuppressed(closeFailure);
            } finally {
                closingAfterRejection = false;
            }
        };
        closingAfterRejection = true;
        final Future<?> closing;
        try {
            closing = CLOSERS.submit(close);
        } catch (Throwable t) {
            // No free thread, or none can be started: close on this one.
            close.run();
            return;
        }
        try {
            closing.get(CLOSE_WAIT_MILLIS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException | TimeoutException e) {
            // The close goes on, or has failed and added its failure to the rejection.
        }
    }

    // Admit I/O before entering the delegate. A blocking read must leave other I/O free to enter.
    private void ensureValidated() throws IOException {
        ensureValidated(false);
    }

    // A read from a socket that was closed, or whose input was shut down, before its first handshake starts no
    // handshake: the delegate stream reports the end of the stream, as without this class.
    private void ensureValidatedForRead() throws IOException {
        ensureValidated(true);
    }

    private void ensureValidated(final boolean reading) throws IOException {
        if (!handshakeInProgress && validated && delegate.getSession() == checkedSession) {
            return;
        }
        handshakeLock.lock();
        try {
            rethrowFailure();
            if (reading && !validated && !handshakeInProgress
                    && (delegate.isClosed() || delegate.isInputShutdown()) && !providerHasSession()) {
                return;
            }
            if (!validated || handshakeInProgress) {
                startHandshake();
            } else if (delegate.getSession() != checkedSession) {
                checkInstalledSession();
            }
        } finally {
            handshakeLock.unlock();
            closeAfterRejection();
        }
    }

    // Whether the provider has negotiated a session. A read from a socket that was closed, or whose input was shut
    // down, before its first check reports the end of the stream only if not: a provider can have completed a
    // handshake without this socket, and buffered data under a session that was never checked. SunJSSE and Conscrypt
    // report no session with their null session, whose cipher suite is SSL_NULL_WITH_NULL_NULL; on a socket that was
    // closed or whose input was shut down, neither starts a handshake to answer.
    private boolean providerHasSession() {
        final SSLSession session = delegate.getSession();
        return session != null && !"SSL_NULL_WITH_NULL_NULL".equals(session.getCipherSuite());
    }

    // Called with handshakeLock held, on a validated socket whose delegate installed another session inside a read or
    // a write, as a renegotiation does.
    private void checkInstalledSession() throws IOException {
        handshakeInProgress = true;
        try {
            validatePeer();
        } finally {
            handshakeInProgress = false;
        }
    }

    // Called after a read or a write of application data that returned normally, before its outcome reaches the
    // caller: the operation may have completed a handshake. Nothing is checked on a socket that was never validated,
    // such as one closed before its first handshake.
    private void afterIo() throws IOException {
        if (validated || failure != null) {
            ensureValidated();
        }
    }

    // Called after each read of application data, whatever its outcome. The client session cache is searched again
    // until a read returns, not on every read for as long as the connection lives.
    private void afterRead(final boolean returned) {
        if (staleLocalIdentity) {
            revalidator.dropIfStale(delegate.getSession());
            if (returned) {
                staleLocalIdentity = false;
            }
        }
    }

    private void rethrowFailure() throws SSLHandshakeException {
        if (failure != null) {
            throw PeerRevalidator.repeatRejection(failure);
        }
    }

    @Override
    public SSLSession getSession() {
        boolean timedOut = false;
        handshakeLock.lock();
        try {
            try {
                ensureValidated();
            } catch (IOException e) {
                // As JSSE does for a failed handshake, return a session that carries no peer identity. JSSE also
                // closes the socket when the handshake times out, instead of leaving it in the middle of the handshake.
                timedOut = e instanceof InterruptedIOException;
                return sessionWithoutPeer();
            }
            return failure == null ? checkedSession : sessionWithoutPeer();
        } finally {
            handshakeLock.unlock();
            closeAfterRejection();
            if (timedOut) {
                try {
                    delegate.close();
                } catch (IOException closeFailure) {
                    // The session is returned all the same.
                }
            }
        }
    }

    private SSLSession sessionWithoutPeer() {
        return context.createSSLEngine().getSession();
    }

    @Override
    public InputStream getInputStream() throws IOException {
        // Report why the peer was rejected instead of only that the socket is closed.
        rethrowFailure();
        final InputStream stream = delegate.getInputStream();
        return new InputStream() {
            @Override
            public int read() throws IOException {
                ensureValidatedForRead();
                readLock.lock();
                try {
                    // Another reader may have had the peer rejected while this one waited for the lock.
                    rethrowFailure();
                    final int value;
                    boolean returned = false;
                    try {
                        value = stream.read();
                        returned = true;
                    } finally {
                        afterRead(returned);
                    }
                    afterIo();
                    return value;
                } finally {
                    readLock.unlock();
                    closeAfterRejection();
                }
            }

            @Override
            public int read(final byte[] buffer, final int offset, final int length) throws IOException {
                checkRange(buffer, offset, length);
                if (length == 0) {
                    return 0;
                }
                ensureValidatedForRead();
                readLock.lock();
                try {
                    rethrowFailure();
                    final int count;
                    try {
                        count = stream.read(buffer, offset, length);
                    } catch (IOException | RuntimeException | Error e) {
                        afterRead(false);
                        throw e;
                    }
                    // From here on the caller's buffer holds data that no check covers yet. Whatever fails before
                    // the check accepts its session, the data is cleared.
                    boolean accepted = false;
                    try {
                        afterRead(true);
                        afterIo();
                        accepted = true;
                    } finally {
                        if (!accepted && count > 0) {
                            Arrays.fill(buffer, offset, offset + count, (byte) 0);
                        }
                    }
                    return count;
                } finally {
                    readLock.unlock();
                    closeAfterRejection();
                }
            }

            // Skips through the checked read above, not through the provider's skip: a provider skips with as many
            // reads as it needs, and a handshake can complete inside each of them, so one skip can discard data of
            // several sessions. Each read here is followed by the check of the session it arrived under.
            @Override
            public long skip(final long count) throws IOException {
                if (count <= 0) {
                    return 0;
                }
                final byte[] discarded = new byte[(int) Math.min(count, SKIP_BUFFER_SIZE)];
                long remaining = count;
                while (remaining > 0) {
                    final int read = read(discarded, 0, (int) Math.min(remaining, discarded.length));
                    if (read < 0) {
                        break;
                    }
                    remaining -= read;
                }
                return count - remaining;
            }

            @Override
            public int available() throws IOException {
                return !handshakeInProgress && validated && delegate.getSession() == checkedSession
                        ? stream.available() : 0;
            }

            @Override
            public void close() throws IOException {
                stream.close();
            }
        };
    }

    // The argument contract of the JSSE streams, applied before the handshake can be started.
    private static void checkRange(final byte[] buffer, final int offset, final int length) {
        if (buffer == null) {
            throw new NullPointerException("buffer");
        }
        if (offset < 0 || length < 0 || length > buffer.length - offset) {
            throw new IndexOutOfBoundsException();
        }
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        rethrowFailure();
        final OutputStream stream = delegate.getOutputStream();
        return new OutputStream() {
            @Override
            public void write(final int value) throws IOException {
                ensureValidated();
                stream.write(value);
                afterIo();
            }

            @Override
            public void write(final byte[] buffer, final int offset, final int length) throws IOException {
                checkRange(buffer, offset, length);
                if (length == 0) {
                    return;
                }
                ensureValidated();
                stream.write(buffer, offset, length);
                afterIo();
            }

            // Before the first check, a flush has nothing to send: every write runs the handshake and its check first,
            // so nothing written through this socket can be buffered yet. It returns without reaching the provider:
            // it does not start a handshake that waits for a silent peer, as when an unused buffered stream is
            // closed, and a provider that runs a whole handshake inside its flush, as Conscrypt's can, does not run
            // one there, outside the check. Once the peer was validated, a handshake is in progress, or a rejection
            // is recorded, the flush is admitted like a write.
            @Override
            public void flush() throws IOException {
                if (!validated && !handshakeInProgress && failure == null) {
                    return;
                }
                ensureValidated();
                stream.flush();
                afterIo();
            }

            @Override
            public void close() throws IOException {
                stream.close();
            }
        };
    }

    @Override
    public void addHandshakeCompletedListener(final HandshakeCompletedListener listener) {
        if (listener == null) {
            throw new IllegalArgumentException("listener is null");
        }
        // The event of the delegate would expose the delegate socket, which does not validate the peer, and its
        // session may not have been checked. The listener receives neither: see deliverPendingEvents.
        final HandshakeCompletedListener adapter = event -> queueEvent(listener);
        synchronized (listeners) {
            if (!listeners.containsKey(listener)) {
                delegate.addHandshakeCompletedListener(adapter);
                listeners.put(listener, adapter);
            }
        }
    }

    // Called by the provider, on whichever thread it reports the handshake: a thread of its own, as with SunJSSE, or
    // the thread inside a call on this socket that performed the handshake, as with Conscrypt. Only the queueing
    // runs here, so a listener never runs inside the provider, nor on a thread that holds a lock of this socket.
    private void queueEvent(final HandshakeCompletedListener listener) {
        synchronized (pendingEvents) {
            if (failure != null) {
                return;
            }
            pendingEvents.add(listener);
        }
        startDelivery();
    }

    // Starts the thread that delivers this socket's pending events, once the peer has passed a check, unless one is
    // running. Events reported before the first check wait for it; after a rejection none are delivered.
    private void startDelivery() {
        synchronized (pendingEvents) {
            if (delivering || pendingEvents.isEmpty() || !validated || failure != null) {
                return;
            }
            delivering = true;
        }
        try {
            final Thread thread = new Thread(this::deliverPendingEvents, "SPIFFE TLS handshake listeners");
            thread.setDaemon(true);
            thread.start();
        } catch (Throwable t) {
            synchronized (pendingEvents) {
                delivering = false;
                pendingEvents.notifyAll();
            }
            log.log(Level.WARNING, "Could not start the thread that calls HandshakeCompletedListeners", t);
        }
    }

    // For tests: waits until no thread delivers this socket's events, which it does once the events that can be
    // delivered have been. Returns false if that did not happen in time.
    boolean awaitDeliveryIdle(final long timeoutMillis) throws InterruptedException {
        final long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        synchronized (pendingEvents) {
            while (delivering) {
                final long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                if (remaining <= 0) {
                    return false;
                }
                pendingEvents.wait(remaining);
            }
            return true;
        }
    }

    private void discardPendingEvents() {
        synchronized (pendingEvents) {
            pendingEvents.clear();
        }
    }

    /**
     * Calls the listeners of the pending events, one after the other, on a thread of its own, as SunJSSE does. A
     * listener is called once for each event the provider reported, after the peer passed a check, and not once the
     * peer has been rejected or the socket closed. Rejection and close are seen before each event is taken from the
     * queue, so an event taken just before close() is still delivered after close() returns. Its event carries the
     * session that passed the check most recently, never the session of the provider's event: that one may not have
     * been checked, may have been replaced since, or may be another object for the same session. If the provider has
     * installed a session since the last check, it is checked first. The thread holds no lock of this socket while a
     * listener runs, and it ends when no event is left, so it does not outlive the socket's events, and does not keep a
     * closed socket alive.
     */
    private void deliverPendingEvents() {
        boolean ended = false;
        try {
            ended = deliverUntilNoneIsLeft();
        } finally {
            if (!ended) {
                // Something unexpected ends this thread: the next event starts another.
                synchronized (pendingEvents) {
                    delivering = false;
                    pendingEvents.notifyAll();
                }
            }
        }
    }

    // Returns true once no event is left, having cleared delivering in the same step, so that an event queued just
    // after starts another thread.
    private boolean deliverUntilNoneIsLeft() {
        while (true) {
            final HandshakeCompletedListener listener;
            synchronized (pendingEvents) {
                if (failure != null || delegate.isClosed()) {
                    pendingEvents.clear();
                }
                listener = pendingEvents.poll();
                if (listener == null) {
                    delivering = false;
                    pendingEvents.notifyAll();
                    return true;
                }
            }
            final SSLSession session;
            try {
                session = checkedCurrentSession();
            } catch (IOException | RuntimeException e) {
                // The peer was rejected, or the session could not be checked: nothing is delivered for this event.
                continue;
            } catch (Throwable t) {
                // Errors too: this event is dropped, and the later ones are still delivered.
                log.log(Level.WARNING, "Could not look up the session for a HandshakeCompletedListener", t);
                continue;
            }
            try {
                listener.handshakeCompleted(new HandshakeCompletedEvent(this, session));
            } catch (Throwable t) {
                // As with SunJSSE, a listener's failure stays on the thread that called it. Errors are logged too:
                // rethrowing one here would only end the thread, and with it the delivery of the other events.
                log.log(Level.WARNING, "A HandshakeCompletedListener threw an exception", t);
            }
        }
    }

    // The session that passed the check most recently, after checking the provider's current session if it has not
    // been checked: a renegotiation may have installed it inside a read that has not checked it yet. Waits for a
    // handshake or a check in progress.
    private SSLSession checkedCurrentSession() throws IOException {
        handshakeLock.lock();
        try {
            rethrowFailure();
            if (delegate.getSession() != checkedSession) {
                checkInstalledSession();
            }
            return checkedSession;
        } finally {
            handshakeLock.unlock();
            closeAfterRejection();
        }
    }

    @Override
    public void removeHandshakeCompletedListener(final HandshakeCompletedListener listener) {
        if (listener == null) {
            throw new IllegalArgumentException("listener is null");
        }
        synchronized (listeners) {
            final HandshakeCompletedListener adapter = listeners.get(listener);
            if (adapter == null) {
                throw new IllegalArgumentException("listener not registered");
            }
            delegate.removeHandshakeCompletedListener(adapter);
            listeners.remove(listener);
        }
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return delegate.getSupportedCipherSuites();
    }

    @Override
    public String[] getEnabledCipherSuites() {
        return delegate.getEnabledCipherSuites();
    }

    @Override
    public void setEnabledCipherSuites(final String[] suites) {
        delegate.setEnabledCipherSuites(suites);
    }

    @Override
    public String[] getSupportedProtocols() {
        return delegate.getSupportedProtocols();
    }

    @Override
    public String[] getEnabledProtocols() {
        return delegate.getEnabledProtocols();
    }

    @Override
    public void setEnabledProtocols(final String[] protocols) {
        delegate.setEnabledProtocols(protocols);
    }

    // A session is checked only after its handshake, so its peer is withheld during the handshake: in a resumed
    // handshake it is the cached peer, which may no longer be accepted.
    @Override
    public SSLSession getHandshakeSession() {
        final SSLSession session = delegate.getHandshakeSession();
        if (session == null) {
            return null;
        }
        UnverifiedSession view = handshakeView;
        if (view == null || !view.isViewOf(session)) {
            view = PeerRevalidator.withoutPeer(session);
            handshakeView = view;
        }
        return view;
    }

    @Override
    public void setUseClientMode(final boolean mode) {
        try {
            delegate.setUseClientMode(mode);
        } finally {
            readModes();
        }
    }

    @Override
    public boolean getUseClientMode() {
        return delegate.getUseClientMode();
    }

    @Override
    public void setNeedClientAuth(final boolean need) {
        try {
            delegate.setNeedClientAuth(need);
        } finally {
            readModes();
        }
    }

    @Override
    public boolean getNeedClientAuth() {
        return delegate.getNeedClientAuth();
    }

    @Override
    public void setWantClientAuth(final boolean want) {
        try {
            delegate.setWantClientAuth(want);
        } finally {
            readModes();
        }
    }

    @Override
    public boolean getWantClientAuth() {
        return delegate.getWantClientAuth();
    }

    @Override
    public void setEnableSessionCreation(final boolean flag) {
        delegate.setEnableSessionCreation(flag);
    }

    @Override
    public boolean getEnableSessionCreation() {
        return delegate.getEnableSessionCreation();
    }

    @Override
    public SSLParameters getSSLParameters() {
        return delegate.getSSLParameters();
    }

    @Override
    public void setSSLParameters(final SSLParameters parameters) {
        try {
            delegate.setSSLParameters(parameters);
        } finally {
            readModes();
        }
    }

    @Override
    public String getApplicationProtocol() {
        return delegate.getApplicationProtocol();
    }

    @Override
    public String getHandshakeApplicationProtocol() {
        return delegate.getHandshakeApplicationProtocol();
    }

    @Override
    public void setHandshakeApplicationProtocolSelector(
            final BiFunction<SSLSocket, List<String>, String> selector) {
        // The selector must receive this socket, not the delegate. The delegate keeps the adapter, and the getter
        // recovers the caller's selector from it, so the wrapper holds no state and no lock of its own: JSSE calls
        // the selector while it holds its own lock, and the selector may call the getter.
        delegate.setHandshakeApplicationProtocolSelector(
                selector == null ? null : new SelectorAdapter(this, selector));
    }

    @Override
    public BiFunction<SSLSocket, List<String>, String> getHandshakeApplicationProtocolSelector() {
        // A provider without selector support reports that here, as it would without the wrapper.
        final BiFunction<SSLSocket, List<String>, String> installed = delegate.getHandshakeApplicationProtocolSelector();
        return installed instanceof SelectorAdapter ? ((SelectorAdapter) installed).selector : installed;
    }

    // Passes this socket to the caller's selector instead of the delegate.
    private static final class SelectorAdapter implements BiFunction<SSLSocket, List<String>, String> {
        private final SSLSocket wrapper;
        private final BiFunction<SSLSocket, List<String>, String> selector;

        SelectorAdapter(final SSLSocket wrapper, final BiFunction<SSLSocket, List<String>, String> selector) {
            this.wrapper = wrapper;
            this.selector = selector;
        }

        @Override
        public String apply(final SSLSocket ignored, final List<String> protocols) {
            return selector.apply(wrapper, protocols);
        }
    }

    @Override
    public void connect(final SocketAddress endpoint) throws IOException {
        delegate.connect(endpoint);
    }

    @Override
    public void connect(final SocketAddress endpoint, final int timeout) throws IOException {
        delegate.connect(endpoint, timeout);
    }

    @Override
    public void bind(final SocketAddress address) throws IOException {
        delegate.bind(address);
    }

    @Override
    public InetAddress getInetAddress() {
        return delegate.getInetAddress();
    }

    @Override
    public InetAddress getLocalAddress() {
        return delegate.getLocalAddress();
    }

    @Override
    public int getPort() {
        return delegate.getPort();
    }

    @Override
    public int getLocalPort() {
        return delegate.getLocalPort();
    }

    @Override
    public SocketAddress getRemoteSocketAddress() {
        return delegate.getRemoteSocketAddress();
    }

    @Override
    public SocketAddress getLocalSocketAddress() {
        return delegate.getLocalSocketAddress();
    }

    @Override
    public SocketChannel getChannel() {
        return delegate.getChannel();
    }

    @Override
    public void setTcpNoDelay(final boolean on) throws SocketException {
        delegate.setTcpNoDelay(on);
    }

    @Override
    public boolean getTcpNoDelay() throws SocketException {
        return delegate.getTcpNoDelay();
    }

    @Override
    public void setSoLinger(final boolean on, final int linger) throws SocketException {
        delegate.setSoLinger(on, linger);
    }

    @Override
    public int getSoLinger() throws SocketException {
        return delegate.getSoLinger();
    }

    @Override
    public void sendUrgentData(final int data) throws IOException {
        delegate.sendUrgentData(data);
    }

    @Override
    public void setOOBInline(final boolean on) throws SocketException {
        delegate.setOOBInline(on);
    }

    @Override
    public boolean getOOBInline() throws SocketException {
        return delegate.getOOBInline();
    }

    @Override
    public void setSoTimeout(final int timeout) throws SocketException {
        delegate.setSoTimeout(timeout);
    }

    @Override
    public int getSoTimeout() throws SocketException {
        return delegate.getSoTimeout();
    }

    @Override
    public void setSendBufferSize(final int size) throws SocketException {
        delegate.setSendBufferSize(size);
    }

    @Override
    public int getSendBufferSize() throws SocketException {
        return delegate.getSendBufferSize();
    }

    @Override
    public void setReceiveBufferSize(final int size) throws SocketException {
        delegate.setReceiveBufferSize(size);
    }

    @Override
    public int getReceiveBufferSize() throws SocketException {
        return delegate.getReceiveBufferSize();
    }

    @Override
    public void setKeepAlive(final boolean on) throws SocketException {
        delegate.setKeepAlive(on);
    }

    @Override
    public boolean getKeepAlive() throws SocketException {
        return delegate.getKeepAlive();
    }

    @Override
    public void setTrafficClass(final int trafficClass) throws SocketException {
        delegate.setTrafficClass(trafficClass);
    }

    @Override
    public int getTrafficClass() throws SocketException {
        return delegate.getTrafficClass();
    }

    @Override
    public void setReuseAddress(final boolean on) throws SocketException {
        delegate.setReuseAddress(on);
    }

    @Override
    public boolean getReuseAddress() throws SocketException {
        return delegate.getReuseAddress();
    }

    // While the provider socket is being closed after a rejection, closing it again would only wait for the same silent
    // peer: the close in progress completes once the peer lets it.
    @Override
    public void close() throws IOException {
        if (closingAfterRejection) {
            return;
        }
        delegate.close();
    }

    @Override
    public void shutdownInput() throws IOException {
        delegate.shutdownInput();
    }

    @Override
    public void shutdownOutput() throws IOException {
        delegate.shutdownOutput();
    }

    @Override
    public boolean isConnected() {
        return delegate.isConnected();
    }

    @Override
    public boolean isBound() {
        return delegate.isBound();
    }

    @Override
    public boolean isClosed() {
        return delegate.isClosed();
    }

    @Override
    public boolean isInputShutdown() {
        return delegate.isInputShutdown();
    }

    @Override
    public boolean isOutputShutdown() {
        return delegate.isOutputShutdown();
    }

    @Override
    public void setPerformancePreferences(final int connectionTime, final int latency, final int bandwidth) {
        delegate.setPerformancePreferences(connectionTime, latency, bandwidth);
    }

    @Override
    public <T> java.net.Socket setOption(final SocketOption<T> name, final T value) throws IOException {
        delegate.setOption(name, value);
        return this;
    }

    @Override
    public <T> T getOption(final SocketOption<T> name) throws IOException {
        return delegate.getOption(name);
    }

    @Override
    public Set<SocketOption<?>> supportedOptions() {
        return delegate.supportedOptions();
    }

    @Override
    public String toString() {
        return delegate.toString();
    }
}
