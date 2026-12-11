package io.spiffe.provider;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;

/**
 * A TLS client on an {@link SSLEngine} over a blocking socket, so that the test decides when each flight is
 * produced, sent and consumed. Output is collected until {@link #flush()}.
 */
final class HandDrivenTlsClient implements Closeable {
    private static final int TIMEOUT_MILLIS = 10_000;

    static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

    final SSLEngine engine;
    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;
    // Read mode between operations: position to limit is unread.
    private final ByteBuffer networkIn = ByteBuffer.allocate(1 << 17);
    private final ByteBuffer networkOut = ByteBuffer.allocate(1 << 17);
    private final ByteBuffer applicationIn = ByteBuffer.allocate(1 << 17);
    private final ByteArrayOutputStream pending = new ByteArrayOutputStream();
    private boolean sentChangeCipherSpec;

    HandDrivenTlsClient(SSLContext context, String host, int port, String protocol) throws IOException {
        engine = context.createSSLEngine(host, port);
        engine.setUseClientMode(true);
        engine.setEnabledProtocols(new String[]{protocol});
        socket = new Socket(InetAddress.getLoopbackAddress(), port);
        socket.setTcpNoDelay(true);
        socket.setSoTimeout(TIMEOUT_MILLIS);
        in = socket.getInputStream();
        out = socket.getOutputStream();
        ((java.nio.Buffer) networkIn).flip();
    }

    void flush() throws IOException {
        if (pending.size() > 0) {
            out.write(pending.toByteArray());
            out.flush();
            pending.reset();
        }
    }

    SSLEngineResult wrap(ByteBuffer source) throws IOException {
        ((java.nio.Buffer) networkOut).clear();
        SSLEngineResult result = engine.wrap(source, networkOut);
        ((java.nio.Buffer) networkOut).flip();
        if (networkOut.hasRemaining()) {
            sentChangeCipherSpec |= networkOut.get(networkOut.position()) == 20;
            byte[] bytes = new byte[networkOut.remaining()];
            networkOut.get(bytes);
            pending.write(bytes, 0, bytes.length);
        }
        return result;
    }

    private void fill() throws IOException {
        networkIn.compact();
        int count = in.read(networkIn.array(), networkIn.position(), networkIn.remaining());
        if (count < 0) {
            ((java.nio.Buffer) networkIn).flip();
            throw new EOFException("the server closed the connection");
        }
        ((java.nio.Buffer) networkIn).position(networkIn.position() + count);
        ((java.nio.Buffer) networkIn).flip();
    }

    // Reads what arrives until the socket is quiet, without unwrapping it.
    private void holdIncoming() throws IOException {
        socket.setSoTimeout(300);
        try {
            while (true) {
                fill();
            }
        } catch (SocketTimeoutException quiet) {
            ((java.nio.Buffer) networkIn).flip();
        } finally {
            socket.setSoTimeout(TIMEOUT_MILLIS);
        }
    }

    private void runTasks() {
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null) {
            task.run();
        }
    }

    /**
     * Drives the handshake until the engine reports FINISHED. With {@code holdLastFlight}, returns false once the
     * client has sent its ChangeCipherSpec and Finished, after reading the server's last flight without
     * consuming it.
     */
    boolean handshake(boolean holdLastFlight) throws IOException {
        while (true) {
            HandshakeStatus status = engine.getHandshakeStatus();
            SSLEngineResult result;
            switch (status) {
                case NEED_WRAP:
                    result = wrap(EMPTY);
                    if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                        return true;
                    }
                    if (result.getStatus() == Status.CLOSED) {
                        throw new IOException("the engine closed while wrapping");
                    }
                    break;
                case NEED_UNWRAP:
                    if (holdLastFlight && sentChangeCipherSpec) {
                        flush();
                        holdIncoming();
                        return false;
                    }
                    if (!networkIn.hasRemaining()) {
                        flush();
                        fill();
                    }
                    result = engine.unwrap(networkIn, applicationIn);
                    if (result.getStatus() == Status.BUFFER_UNDERFLOW) {
                        flush();
                        fill();
                    } else if (result.getStatus() == Status.CLOSED) {
                        throw new IOException("the engine closed while unwrapping");
                    }
                    if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                        return true;
                    }
                    break;
                case NEED_TASK:
                    runTasks();
                    break;
                default:
                    throw new IllegalStateException("handshake status " + status);
            }
        }
    }

    void sendApplicationData(int value) throws IOException {
        SSLEngineResult result = wrap(ByteBuffer.wrap(new byte[]{(byte) value}));
        if (result.bytesConsumed() != 1) {
            throw new IOException("the application byte was not consumed: " + result);
        }
        flush();
    }

    int readApplicationData() throws IOException {
        while (true) {
            ((java.nio.Buffer) applicationIn).clear();
            if (!networkIn.hasRemaining()) {
                fill();
            }
            SSLEngineResult result = engine.unwrap(networkIn, applicationIn);
            runTasks();
            if (result.getStatus() == Status.BUFFER_UNDERFLOW) {
                fill();
            } else if (result.getStatus() == Status.CLOSED) {
                return -1;
            }
            if (result.bytesProduced() > 0) {
                return applicationIn.get(0);
            }
            if (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                wrap(EMPTY);
                flush();
            }
        }
    }

    @Override
    public void close() {
        try {
            socket.close();
        } catch (IOException ignored) {
            // Closing.
        }
    }
}
