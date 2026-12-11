package io.spiffe.provider;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import java.security.Principal;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.List;

/**
 * A view of a session whose peer check is pending or rejected. It keeps properties such as the buffer sizes, the
 * protocol and the requested server names, and withholds identity, session cache access and session bindings.
 * <p>
 * A class of its own, not a proxy: defining a proxy class needs a class loader, which a SecurityManager can deny, and
 * callers can rely on the view being an {@link ExtendedSSLSession}, as provider sessions are.
 */
final class UnverifiedSession extends ExtendedSSLSession {

    private static final String UNVERIFIED = "peer not verified";

    private final SSLSession session;

    UnverifiedSession(final SSLSession session) {
        this.session = session;
    }

    boolean isViewOf(final SSLSession candidate) {
        return session == candidate;
    }

    @Override
    public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
        throw new SSLPeerUnverifiedException(UNVERIFIED);
    }

    // Abstract in Java 8 and deprecated since: it returns the peer chain too.
    @Override
    @SuppressWarnings({"deprecation", "removal"})
    public javax.security.cert.X509Certificate[] getPeerCertificateChain() throws SSLPeerUnverifiedException {
        throw new SSLPeerUnverifiedException(UNVERIFIED);
    }

    @Override
    public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
        throw new SSLPeerUnverifiedException(UNVERIFIED);
    }

    // The local identity belongs to the session too: without a peer, the session is not one to identify with.
    @Override
    public Certificate[] getLocalCertificates() {
        return null;
    }

    @Override
    public Principal getLocalPrincipal() {
        return null;
    }

    @Override
    public SSLSessionContext getSessionContext() {
        return null;
    }

    @Override
    public byte[] getId() {
        return new byte[0];
    }

    @Override
    public boolean isValid() {
        return false;
    }

    // The view itself is never valid, but a caller can still drop the session, for example to make the next
    // connection use a full handshake.
    @Override
    public void invalidate() {
        session.invalidate();
    }

    @Override
    public Object getValue(final String name) {
        return null;
    }

    @Override
    public String[] getValueNames() {
        return new String[0];
    }

    // A binding callback on the session would receive the original session.
    @Override
    public void putValue(final String name, final Object value) {
        throw new IllegalStateException("TLS peer is not verified");
    }

    @Override
    public void removeValue(final String name) {
        throw new IllegalStateException("TLS peer is not verified");
    }

    @Override
    public String getCipherSuite() {
        return session.getCipherSuite();
    }

    @Override
    public String getProtocol() {
        return session.getProtocol();
    }

    @Override
    public String getPeerHost() {
        return session.getPeerHost();
    }

    @Override
    public int getPeerPort() {
        return session.getPeerPort();
    }

    @Override
    public long getCreationTime() {
        return session.getCreationTime();
    }

    @Override
    public long getLastAccessedTime() {
        return session.getLastAccessedTime();
    }

    @Override
    public int getPacketBufferSize() {
        return session.getPacketBufferSize();
    }

    @Override
    public int getApplicationBufferSize() {
        return session.getApplicationBufferSize();
    }

    @Override
    public String[] getLocalSupportedSignatureAlgorithms() {
        return session instanceof ExtendedSSLSession
                ? ((ExtendedSSLSession) session).getLocalSupportedSignatureAlgorithms() : new String[0];
    }

    @Override
    public String[] getPeerSupportedSignatureAlgorithms() {
        return session instanceof ExtendedSSLSession
                ? ((ExtendedSSLSession) session).getPeerSupportedSignatureAlgorithms() : new String[0];
    }

    @Override
    public List<SNIServerName> getRequestedServerNames() {
        return session instanceof ExtendedSSLSession
                ? ((ExtendedSSLSession) session).getRequestedServerNames() : Collections.<SNIServerName>emptyList();
    }

    // Java 9 and later: the peer's certificate status responses are part of its identity.
    public List<byte[]> getStatusResponses() {
        return Collections.emptyList();
    }

    @Override
    public String toString() {
        return "Unverified TLS session";
    }
}
