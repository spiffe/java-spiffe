package io.spiffe.provider;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyManagementException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.function.Supplier;

/**
 * An {@link SSLContext} whose sockets and engines validate the peer again after each handshake, including
 * resumed handshakes. It delegates TLS to an initialized context.
 */
final class RevalidatingSslContext extends SSLContext {

    private RevalidatingSslContext(final SSLContext delegate, final PeerRevalidator revalidator) {
        super(new Spi(delegate, revalidator), delegate.getProvider(), delegate.getProtocol());
    }

    static SSLContext wrap(final SSLContext initialized, final SpiffeTrustManager trustManager) {
        return wrap(initialized, trustManager, null);
    }

    /**
     * @param localLeaf the current local leaf certificate. Client sessions negotiated with another one are dropped
     *                  from the client session cache, see {@link PeerRevalidator#dropIfStale(javax.net.ssl.SSLSession)}.
     */
    static SSLContext wrap(final SSLContext initialized, final SpiffeTrustManager trustManager,
                           final Supplier<X509Certificate> localLeaf) {
        return new RevalidatingSslContext(initialized,
                new PeerRevalidator(trustManager, localLeaf, initialized.getClientSessionContext()));
    }

    private static final class Spi extends SSLContextSpi {
        private final SSLContext delegate;
        private final PeerRevalidator revalidator;

        Spi(final SSLContext delegate, final PeerRevalidator revalidator) {
            this.delegate = delegate;
            this.revalidator = revalidator;
        }

        @Override
        protected void engineInit(final KeyManager[] keyManagers, final TrustManager[] trustManagers,
                                  final SecureRandom secureRandom) throws KeyManagementException {
            // New trust managers would not be the ones applied after the handshake.
            throw new KeyManagementException("This SSLContext is already initialized and cannot be initialized again");
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            return new SocketFactory(delegate.getSocketFactory(), delegate, revalidator);
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            return new ServerFactory(delegate.getServerSocketFactory(), delegate, revalidator);
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return new RevalidatingSslEngine(delegate.createSSLEngine(), revalidator);
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(final String host, final int port) {
            return new RevalidatingSslEngine(delegate.createSSLEngine(host, port), revalidator);
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return delegate.getServerSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return delegate.getClientSessionContext();
        }

        @Override
        protected SSLParameters engineGetDefaultSSLParameters() {
            return delegate.getDefaultSSLParameters();
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return delegate.getSupportedSSLParameters();
        }
    }

    private static final class SocketFactory extends SSLSocketFactory {
        private final SSLSocketFactory delegate;
        private final SSLContext context;
        private final PeerRevalidator revalidator;

        SocketFactory(final SSLSocketFactory delegate, final SSLContext context, final PeerRevalidator revalidator) {
            this.delegate = delegate;
            this.context = context;
            this.revalidator = revalidator;
        }

        private Socket wrap(final Socket socket) {
            return new RevalidatingSslSocket((SSLSocket) socket, context, revalidator);
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }

        @Override
        public Socket createSocket() throws IOException {
            return wrap(delegate.createSocket());
        }

        @Override
        public Socket createSocket(final Socket socket, final String host, final int port, final boolean autoClose)
                throws IOException {
            return wrap(delegate.createSocket(socket, host, port, autoClose));
        }

        @Override
        public Socket createSocket(final Socket socket, final InputStream consumed, final boolean autoClose)
                throws IOException {
            return wrap(delegate.createSocket(socket, consumed, autoClose));
        }

        @Override
        public Socket createSocket(final String host, final int port) throws IOException {
            return wrap(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(final String host, final int port, final InetAddress localHost, final int localPort)
                throws IOException {
            return wrap(delegate.createSocket(host, port, localHost, localPort));
        }

        @Override
        public Socket createSocket(final InetAddress host, final int port) throws IOException {
            return wrap(delegate.createSocket(host, port));
        }

        @Override
        public Socket createSocket(final InetAddress address, final int port, final InetAddress localAddress,
                                   final int localPort) throws IOException {
            return wrap(delegate.createSocket(address, port, localAddress, localPort));
        }
    }

    private static final class ServerFactory extends SSLServerSocketFactory {
        private final SSLServerSocketFactory delegate;
        private final SSLContext context;
        private final PeerRevalidator revalidator;

        ServerFactory(final SSLServerSocketFactory delegate, final SSLContext context,
                      final PeerRevalidator revalidator) {
            this.delegate = delegate;
            this.context = context;
            this.revalidator = revalidator;
        }

        private ServerSocket wrap(final ServerSocket socket) throws IOException {
            return new RevalidatingSslServerSocket((SSLServerSocket) socket, context, revalidator);
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }

        @Override
        public ServerSocket createServerSocket() throws IOException {
            return wrap(delegate.createServerSocket());
        }

        @Override
        public ServerSocket createServerSocket(final int port) throws IOException {
            return wrap(delegate.createServerSocket(port));
        }

        @Override
        public ServerSocket createServerSocket(final int port, final int backlog) throws IOException {
            return wrap(delegate.createServerSocket(port, backlog));
        }

        @Override
        public ServerSocket createServerSocket(final int port, final int backlog, final InetAddress address)
                throws IOException {
            return wrap(delegate.createServerSocket(port, backlog, address));
        }
    }
}
