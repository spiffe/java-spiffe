package io.spiffe.provider;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.function.BiFunction;

/**
 * An {@link SSLEngine} that validates the peer after each handshake.
 * <p>
 * The peer of each session is validated once: when the delegate reports {@code FINISHED} with a session that has not
 * been checked, or before the first application data of such a session is passed in either direction. The second
 * condition is needed because a SunJSSE TLS 1.3 server can unwrap application data from the client before it
 * reports {@code FINISHED}. A {@code FINISHED} that keeps the session, after a TLS 1.3 KeyUpdate or
 * NewSessionTicket or a TLS 1.2 renegotiation that resumes the current session, does not trigger a new check.
 * <p>
 * A client engine drops a session from the session cache when the session carries a local certificate other than the
 * current SVID, see {@link PeerRevalidator#dropIfStale(SSLSession)}.
 * <p>
 * {@code wrap} and {@code unwrap} each hold one lock for the delegate call, the validation it triggers and the
 * decision to return the result. A check that is pending after a later {@code FINISHED} (a TLS 1.2 renegotiation
 * that establishes a new session) therefore holds back the opposite direction too, and a rejection is final:
 * nothing is returned after it. The delegate serializes {@code wrap} and {@code unwrap} on its own state in the same
 * way, so the lock adds no new ordering for SunJSSE.
 * <p>
 * The convenience {@code wrap} and {@code unwrap} methods of {@link SSLEngine} call the two overridden here.
 */
final class RevalidatingSslEngine extends SSLEngine {

    private static final ByteBuffer[] NO_DATA = {ByteBuffer.allocate(0)};

    private final SSLEngine delegate;
    private final PeerRevalidator revalidator;
    // Guards the delegate calls of wrap and unwrap together with the validation decision.
    private final Object ioLock = new Object();
    private volatile boolean validationInProgress;
    private volatile SSLHandshakeException failure;
    private volatile SSLSession rejectedSession;
    // The session object that last passed the check. The delegate installs a new session inside wrap or unwrap,
    // before the check can start, so only this object may be returned with its peer.
    private volatile SSLSession checkedSession;
    // The view returned for the current session until it is checked, so that callers get the same object each time.
    private volatile UnverifiedSession pendingView;
    // The same for the handshake session.
    private volatile UnverifiedSession handshakeView;
    // Set on a client whose session carries a local certificate other than the current SVID, until it receives
    // application data. Guarded by ioLock.
    private boolean staleLocalIdentity;

    RevalidatingSslEngine(final SSLEngine delegate, final PeerRevalidator revalidator) {
        super(delegate.getPeerHost(), delegate.getPeerPort());
        this.delegate = delegate;
        this.revalidator = revalidator;
    }

    @Override
    public SSLEngineResult wrap(final ByteBuffer[] sources, final int offset, final int length,
                                final ByteBuffer destination) throws SSLException {
        checkArguments(sources, offset, length);
        if (destination == null) {
            throw new IllegalArgumentException("Null destination buffer");
        }
        synchronized (ioLock) {
            if (failure != null) {
                // No application data is consumed. The delegate still sends what it queued before the rejection: a
                // TLS 1.3 server sends the NewSessionTicket for the rejected client before the alert. A resumption
                // with that ticket is checked like any other, and the alert drops it from the client cache.
                closeOutboundQuietly(failure);
                return delegate.wrap(NO_DATA, 0, 1, destination);
            }
            final int start = destination.position();
            final SSLEngineResult result = delegate.wrap(sources, offset, length, destination);
            boolean accepted = false;
            try {
                afterOperation(result, result.bytesConsumed(), false);
                accepted = true;
            } finally {
                if (!accepted) {
                    discard(destination, start);
                }
            }
            return result;
        }
    }

    @Override
    public SSLEngineResult unwrap(final ByteBuffer source, final ByteBuffer[] destinations, final int offset,
                                  final int length) throws SSLException {
        if (source == null) {
            throw new IllegalArgumentException("Null source buffer");
        }
        checkArguments(destinations, offset, length);
        synchronized (ioLock) {
            if (failure != null) {
                throw PeerRevalidator.repeatRejection(failure);
            }
            final int[] starts = new int[length];
            for (int i = 0; i < length; i++) {
                starts[i] = destinations[offset + i].position();
            }
            final SSLEngineResult result = delegate.unwrap(source, destinations, offset, length);
            boolean accepted = false;
            try {
                afterOperation(result, result.bytesProduced(), true);
                accepted = true;
            } finally {
                if (!accepted) {
                    for (int i = 0; i < length; i++) {
                        discard(destinations[offset + i], starts[i]);
                    }
                }
            }
            return result;
        }
    }

    // The argument contract of SSLEngine.wrap and unwrap, applied before any buffer is touched.
    private static void checkArguments(final ByteBuffer[] buffers, final int offset, final int length) {
        if (buffers == null) {
            throw new IllegalArgumentException("Null buffer array");
        }
        if (offset < 0 || length < 0 || offset > buffers.length - length) {
            throw new IndexOutOfBoundsException();
        }
        for (int i = offset; i < offset + length; i++) {
            if (buffers[i] == null) {
                throw new IllegalArgumentException("Null buffer in the array at index " + i);
            }
        }
    }

    // Called with ioLock held. Each session is checked once. A TLS 1.3 KeyUpdate or NewSessionTicket, and a TLS 1.2
    // renegotiation that resumes the current session, also make the delegate report FINISHED, but they keep the
    // session and its peer, so they do not trigger another check.
    private void afterOperation(final SSLEngineResult result, final int applicationBytes, final boolean inbound)
            throws SSLException {
        final boolean finished = result.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.FINISHED;
        if (!finished && applicationBytes == 0) {
            return;
        }
        final SSLSession session = delegate.getSession();
        if (finished && delegate.getUseClientMode()) {
            if (session != checkedSession) {
                staleLocalIdentity = revalidator.dropIfStale(session);
            } else if (staleLocalIdentity) {
                // A TLS 1.3 NewSessionTicket reports FINISHED too, and caches the session again. A server sends its
                // tickets before its application data, so the search stops once application data arrives: a later
                // FINISHED, such as that of a KeyUpdate, does not search the cache again.
                revalidator.dropIfStale(session);
            }
        }
        if (inbound && applicationBytes > 0) {
            staleLocalIdentity = false;
        }
        if (session == checkedSession) {
            return;
        }
        validationInProgress = true;
        try {
            validatePeer(session);
        } finally {
            validationInProgress = false;
        }
    }

    // Called with ioLock held.
    private void validatePeer(final SSLSession session) throws SSLHandshakeException {
        try {
            revalidator.validate(session, delegate.getUseClientMode(), delegate.getNeedClientAuth());
            checkedSession = session;
        } catch (Throwable t) {
            // Any failure, Errors included, is a permanent rejection. It is recorded before anything that can throw or
            // wait, such as invalidating the session.
            final SSLHandshakeException e = PeerRevalidator.rejectionOf(session, t);
            failure = e;
            revalidator.invalidateRejected(session, t, e);
            if (!delegate.getUseClientMode()) {
                failDelegateWithAlert(e);
            }
            closeOutboundQuietly(e);
            try {
                rejectedSession = PeerRevalidator.withoutPeer(session);
            } catch (Throwable viewFailure) {
                e.addSuppressed(viewFailure);
            }
            throw e;
        }
    }

    // A server cannot revoke the session ticket of a client it rejects, and a SunJSSE client drops a session when it
    // receives a fatal alert, not on a close_notify. Without the alert, a client that does not drop the session on
    // its own would offer it again on every connection and be rejected each time.
    //
    // SSLEngine has no public API to send an alert, but the delegate sends a fatal alert when it fails to read a
    // record. The record below is deliberately invalid: an application_data record (type 23, version 0x0303) whose
    // 48 bytes of body were not produced by the peer's cipher, so it fails authentication (bad_record_mac) under the
    // keys of the finished handshake. Nothing it could produce is used. If the delegate does not fail, the
    // connection is closed with a close_notify, as without this step.
    private void failDelegateWithAlert(final SSLHandshakeException rejection) {
        final ByteBuffer invalidRecord = ByteBuffer.allocate(5 + 48);
        invalidRecord.put(0, (byte) 23).put(1, (byte) 3).put(2, (byte) 3).put(4, (byte) 48);
        for (int i = 5; i < invalidRecord.limit(); i++) {
            invalidRecord.put(i, (byte) (i * 31));
        }
        try {
            delegate.unwrap(invalidRecord,
                    ByteBuffer.allocate(Math.max(delegate.getSession().getApplicationBufferSize(), 1 << 14)));
        } catch (SSLException expected) {
            // The delegate is now closed, with the alert pending for the next wrap.
        } catch (Throwable e) {
            rejection.addSuppressed(e);
        }
    }

    // The rejection is the primary failure: a problem while closing is only attached to it.
    private void closeOutboundQuietly(final SSLHandshakeException rejection) {
        try {
            delegate.closeOutbound();
        } catch (Throwable e) {
            rejection.addSuppressed(e);
        }
    }

    // Erases what the delegate wrote, so that rejected data is not left in the caller's buffer.
    private static void discard(final ByteBuffer buffer, final int start) {
        for (int i = start; i < buffer.position(); i++) {
            buffer.put(i, (byte) 0);
        }
        // Through Buffer: ByteBuffer.position(int) returns ByteBuffer only from Java 9 on.
        ((Buffer) buffer).position(start);
    }

    @Override
    public Runnable getDelegatedTask() {
        return delegate.getDelegatedTask();
    }

    @Override
    public void closeInbound() throws SSLException {
        delegate.closeInbound();
    }

    @Override
    public boolean isInboundDone() {
        return delegate.isInboundDone();
    }

    @Override
    public void closeOutbound() {
        delegate.closeOutbound();
    }

    @Override
    public boolean isOutboundDone() {
        return delegate.isOutboundDone();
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

    @Override
    public SSLSession getSession() {
        // JSSE callbacks can query session metadata under the provider's lock. Keep this path free of ioLock.
        final SSLSession rejected = rejectedSession;
        if (rejected != null) {
            return rejected;
        }
        // Read before the delegate session: a check that passes in between can only make the result stricter.
        final SSLSession checked = checkedSession;
        final SSLSession session = delegate.getSession();
        final SSLSession newlyRejected = rejectedSession;
        if (newlyRejected != null) {
            return newlyRejected;
        }
        final boolean exposable = session == checked && !validationInProgress && failure == null;
        return exposable ? session : pendingViewOf(session);
    }

    private SSLSession pendingViewOf(final SSLSession session) {
        UnverifiedSession view = pendingView;
        if (view == null || !view.isViewOf(session)) {
            view = PeerRevalidator.withoutPeer(session);
            pendingView = view;
        }
        return view;
    }

    // A session is checked only after its handshake, so its peer is withheld during the handshake: in a resumed
    // handshake it is the cached peer, which may no longer be accepted.
    @Override
    public SSLSession getHandshakeSession() {
        if (validationInProgress || failure != null) {
            return null;
        }
        final SSLSession session = delegate.getHandshakeSession();
        if (session == null || validationInProgress || failure != null) {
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
    public void beginHandshake() throws SSLException {
        if (failure != null) {
            throw PeerRevalidator.repeatRejection(failure);
        }
        delegate.beginHandshake();
    }

    @Override
    public SSLEngineResult.HandshakeStatus getHandshakeStatus() {
        return delegate.getHandshakeStatus();
    }

    @Override
    public void setUseClientMode(final boolean mode) {
        delegate.setUseClientMode(mode);
    }

    @Override
    public boolean getUseClientMode() {
        return delegate.getUseClientMode();
    }

    @Override
    public void setNeedClientAuth(final boolean need) {
        delegate.setNeedClientAuth(need);
    }

    @Override
    public boolean getNeedClientAuth() {
        return delegate.getNeedClientAuth();
    }

    @Override
    public void setWantClientAuth(final boolean want) {
        delegate.setWantClientAuth(want);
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
        delegate.setSSLParameters(parameters);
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
            final BiFunction<SSLEngine, List<String>, String> selector) {
        // The selector must receive this engine, not the delegate. The delegate keeps the adapter, and the getter
        // recovers the caller's selector from it, so the wrapper holds no state and no lock of its own: JSSE calls
        // the selector while it holds its own lock, and the selector may call the getter.
        delegate.setHandshakeApplicationProtocolSelector(
                selector == null ? null : new SelectorAdapter(this, selector));
    }

    @Override
    public BiFunction<SSLEngine, List<String>, String> getHandshakeApplicationProtocolSelector() {
        // A provider without selector support reports that here, as it would without the wrapper.
        final BiFunction<SSLEngine, List<String>, String> installed = delegate.getHandshakeApplicationProtocolSelector();
        return installed instanceof SelectorAdapter ? ((SelectorAdapter) installed).selector : installed;
    }

    // Passes this engine to the caller's selector instead of the delegate.
    private static final class SelectorAdapter implements BiFunction<SSLEngine, List<String>, String> {
        private final SSLEngine wrapper;
        private final BiFunction<SSLEngine, List<String>, String> selector;

        SelectorAdapter(final SSLEngine wrapper, final BiFunction<SSLEngine, List<String>, String> selector) {
            this.wrapper = wrapper;
            this.selector = selector;
        }

        @Override
        public String apply(final SSLEngine ignored, final List<String> protocols) {
            return selector.apply(wrapper, protocols);
        }
    }

    @Override
    public String toString() {
        return delegate.toString();
    }
}
