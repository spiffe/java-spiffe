package io.spiffe.provider;

import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.X509TrustManager;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Applies a trust manager to the peer certificate chain of a negotiated TLS session.
 * <p>
 * JSSE does not call the trust manager when it resumes a session, so the sockets and engines of a
 * {@link RevalidatingSslContext} use this class after the handshake.
 */
final class PeerRevalidator {

    // The SPIFFE trust manager does not use the key exchange type.
    private static final String AUTH_TYPE = "UNKNOWN";

    private final X509TrustManager trustManager;
    // The current local leaf certificate, or null if it is not known.
    private final Supplier<X509Certificate> localLeaf;
    // The client session cache of the delegate context, or null.
    private final SSLSessionContext clientSessions;
    // Held while this class invalidates a session or enumerates the client session cache, so that no two of those run
    // at once for one context. SunJSSE takes the cache's lock and then a session's lock when getIds() invalidates a
    // session that timed out while cached, and a session's lock and then the cache's lock when a session is
    // invalidated: two threads doing one each deadlock if they meet on such a session. A lock, not a monitor: a
    // monitor held while waiting pins the carrier thread of a virtual thread on JDK 21 to 23.
    private final ReentrantLock invalidations = new ReentrantLock();

    PeerRevalidator(final X509TrustManager trustManager) {
        this(trustManager, null, null);
    }

    PeerRevalidator(final X509TrustManager trustManager, final Supplier<X509Certificate> localLeaf,
                    final SSLSessionContext clientSessions) {
        this.trustManager = trustManager;
        this.localLeaf = localLeaf;
        this.clientSessions = clientSessions;
    }

    /**
     * Drops a client session that was negotiated with a local certificate other than the current one, together with
     * every such session in the client session cache, so that the next connection presents the current SVID in a
     * full handshake. The connection itself is not affected.
     * <p>
     * A server cannot make a client drop a session ticket: invalidating the session on the server does not revoke the
     * ticket. A client that keeps resuming a session with its old SVID is rejected, after the SVID expires, by a server
     * that checks resumed sessions, on every attempt.
     * <p>
     * Invalidating the session alone is not enough. With TLS 1.3, SunJSSE caches a session for each NewSessionTicket,
     * and from JDK 21 on that is a copy that an earlier {@code invalidate()} of the connection session does not reach.
     * The cache is therefore searched as well, which takes its size in time. A connection searches it when its
     * handshake yields an outdated session. A socket searches it once more when its first read returns, after the
     * tickets that servers send before their application data. An engine searches it on each handshake event, such
     * as a ticket or a KeyUpdate, until it receives application data. A session cached from a ticket that arrives
     * later is dropped by the connection that resumes it.
     * <p>
     * Invalidating a cached session also removes the cache entry for its host and port, which can hold a session
     * negotiated with the current SVID. The next connection to that server then makes a full handshake.
     *
     * @param session a session negotiated by the local client
     * @return whether the session carries a local certificate other than the current one
     */
    boolean dropIfStale(final SSLSession session) {
        if (localLeaf == null || session == null) {
            return false;
        }
        final X509Certificate current;
        try {
            current = localLeaf.get();
            if (current == null || !isStale(session, current)) {
                return false;
            }
        } catch (RuntimeException e) {
            // The SVID is not available: sessions are kept, as they would be without this check.
            return false;
        }
        invalidations.lock();
        try {
            session.invalidate();
            if (clientSessions != null) {
                for (final Enumeration<byte[]> ids = clientSessions.getIds(); ids.hasMoreElements(); ) {
                    final SSLSession cached = clientSessions.getSession(ids.nextElement());
                    if (cached != null && isStale(cached, current)) {
                        cached.invalidate();
                    }
                }
            }
            return true;
        } catch (RuntimeException e) {
            // The SVID or the cache is not available: sessions are kept, as they would be without this check.
            return false;
        } finally {
            invalidations.unlock();
        }
    }

    // A session without a local certificate has nothing to replace.
    private static boolean isStale(final SSLSession session, final X509Certificate current) {
        final Certificate[] local = session.getLocalCertificates();
        return local != null && local.length > 0 && !current.equals(local[0]);
    }

    /**
     * Validates the peer of a session. On rejection the session is invalidated and an exception is thrown.
     * Every failure to complete the validation is a rejection.
     *
     * @param session        the negotiated session
     * @param clientMode     whether the local end is the TLS client
     * @param needClientAuth whether the local server requires client authentication
     * @throws SSLHandshakeException if the peer is rejected or cannot be validated
     */
    void validate(final SSLSession session, final boolean clientMode, final boolean needClientAuth)
            throws SSLHandshakeException {
        try {
            final Certificate[] certificates;
            try {
                certificates = session.getPeerCertificates();
            } catch (SSLPeerUnverifiedException e) {
                // A server that does not require client authentication accepts anonymous clients.
                if (!clientMode && !needClientAuth) {
                    return;
                }
                throw rejection(session, e);
            }
            // Throws ArrayStoreException, a rejection, if the chain is not made of X.509 certificates.
            final X509Certificate[] chain =
                    Arrays.copyOf(certificates, certificates.length, X509Certificate[].class);
            if (clientMode) {
                trustManager.checkServerTrusted(chain, AUTH_TYPE);
            } else {
                trustManager.checkClientTrusted(chain, AUTH_TYPE);
            }
        } catch (SSLHandshakeException e) {
            throw e;
        } catch (Throwable e) {
            // Errors too: a verifier that cannot complete must not leave the session accepted.
            throw rejection(session, e);
        }
    }


    // The exception is built first, so that a failure while invalidating the session cannot replace it.
    private SSLHandshakeException rejection(final SSLSession session, final Throwable cause) {
        final SSLHandshakeException exception =
                new SSLHandshakeException("Peer validation after the TLS handshake failed: " + cause.getMessage());
        exception.initCause(cause);
        invalidations.lock();
        try {
            session.invalidate();
        } catch (Throwable e) {
            // Errors included: the rejection must not be lost to a failure while cleaning up.
            exception.addSuppressed(e);
        } finally {
            invalidations.unlock();
        }
        return exception;
    }

    /**
     * Returns the rejection for a failure of the check: the failure itself if it is one, which {@link #validate}
     * throws after invalidating the session, otherwise a new rejection. Neither invalidates the session nor throws:
     * a socket or an engine that has decided to reject records the rejection first, and then calls
     * {@link #invalidateRejected}, which can take time or fail.
     */
    static SSLHandshakeException rejectionOf(final SSLSession session, final Throwable failure) {
        if (failure instanceof SSLHandshakeException) {
            return (SSLHandshakeException) failure;
        }
        try {
            final SSLHandshakeException exception = new SSLHandshakeException(
                    "Peer validation after the TLS handshake failed: "
                            + (session == null ? String.valueOf(failure) : failure.getMessage()));
            exception.initCause(failure);
            return exception;
        } catch (Throwable describing) {
            final SSLHandshakeException exception =
                    new SSLHandshakeException("Peer validation after the TLS handshake failed");
            exception.initCause(failure);
            exception.addSuppressed(describing);
            return exception;
        }
    }

    /**
     * Invalidates the session of a rejection that {@link #rejectionOf} built, unless {@link #validate} already did.
     * A failure, Errors included, is added to the rejection.
     */
    void invalidateRejected(final SSLSession session, final Throwable failure, final SSLHandshakeException rejection) {
        if (session == null || failure instanceof SSLHandshakeException) {
            return;
        }
        invalidations.lock();
        try {
            session.invalidate();
        } catch (Throwable e) {
            rejection.addSuppressed(e);
        } finally {
            invalidations.unlock();
        }
    }

    // A sticky rejection is rethrown with a new stack trace and the original as its cause.
    static SSLHandshakeException repeatRejection(final SSLHandshakeException failure) {
        final SSLHandshakeException exception = new SSLHandshakeException(failure.getMessage());
        exception.initCause(failure);
        return exception;
    }

    /**
     * Returns an invalid view for a session whose peer check is pending or rejected. The view keeps properties such
     * as the buffer sizes available and withholds identity, session cache access, and session bindings.
     */
    static UnverifiedSession withoutPeer(final SSLSession session) {
        return new UnverifiedSession(session);
    }
}
