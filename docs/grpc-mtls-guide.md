# gRPC mTLS with java-spiffe

This guide builds a gRPC server and client on Netty that authenticate each other with X.509-SVIDs from the SPIFFE Workload API. Each side authorizes the peer's exact SPIFFE ID, validates the peer on resumed TLS sessions, and uses rotated SVIDs without a restart. The last sections show how to test the setup without SPIRE.

## Dependencies

In `gradle.properties`, set `javaSpiffeVersion` to the java-spiffe release you use. Set `grpcVersion` to the value in [build.gradle](../build.gradle) at that release tag unless you've tested another version.

```gradle
dependencies {
    implementation platform("io.spiffe:java-spiffe-bom:$javaSpiffeVersion")
    implementation 'io.spiffe:java-spiffe-core'
    implementation 'io.spiffe:java-spiffe-provider'

    implementation "io.grpc:grpc-netty:$grpcVersion"
    implementation "io.grpc:grpc-protobuf:$grpcVersion"
    implementation "io.grpc:grpc-stub:$grpcVersion"
}
```

With Maven, import `io.spiffe:java-spiffe-bom` in `dependencyManagement` (see [Bill of Materials](../README.md#bill-of-materials-bom)) and declare the same artifacts.

The snippets use `grpc-netty`. With `grpc-netty-shaded`, import the same classes with the `io.grpc.netty.shaded.` prefix, for example `io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder` and `io.grpc.netty.shaded.io.netty.handler.ssl.JdkSslContext`.

`java-spiffe-core` also needs a Workload API transport module for the platform it runs on. The published `java-spiffe-provider` declares only `grpc-netty-linux`. To run on macOS, for example during local development, add the module for your architecture:

```gradle
runtimeOnly 'io.spiffe:grpc-netty-macos-aarch64'   // Apple silicon; use grpc-netty-macos on Intel
```

See [Native transport modules](../README.md#native-transport-modules) for the modules and the errors when one is missing.

## Server

The server and client run as separate workloads, `spiffe://example.org/server` and `spiffe://example.org/client`. The snippets leave out the [imports and checked exceptions](#appendix-imports-and-checked-exceptions), and your service implementation, `greeterService`.

```java
// Reads the Workload API address from SPIFFE_ENDPOINT_SOCKET.
DefaultX509Source serverSource = DefaultX509Source.newSource(X509SourceOptions.builder()
        .initTimeout(Duration.ofSeconds(30))
        .build());
Server server;
try {
    SSLContext serverTls = SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
            .x509Source(serverSource)
            .spiffeIdVerifier(SpiffeIdVerifier.acceptId(SpiffeId.parse("spiffe://example.org/client")))
            .build());

    ApplicationProtocolConfig alpn = new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, ApplicationProtocolNames.HTTP_2);

    server = NettyServerBuilder.forPort(50051)
            .addService(greeterService)
            .sslContext(new JdkSslContext(serverTls, false, null, IdentityCipherSuiteFilter.INSTANCE, alpn,
                    ClientAuth.REQUIRE, null, false))
            .maxConnectionAge(30, TimeUnit.MINUTES)
            .maxConnectionAgeGrace(1, TimeUnit.MINUTES)
            .build()
            .start();
} catch (Throwable e) {
    try {
        serverSource.close(); // the server didn't start, so nothing else uses the source
    } catch (RuntimeException closeFailure) {
        e.addSuppressed(closeFailure);
    }
    throw e;
}
```

- **`JdkSslContext` around a `SpiffeSslContextFactory` context.** This is the only gRPC setup that java-spiffe supports for [validating the peer on resumed sessions](../java-spiffe-provider/README.md#validate-the-peer-on-resumed-sessions). A context built with `GrpcSslContexts` from `SpiffeKeyManager` and `SpiffeTrustManager`, or from their factories, doesn't validate the peer on resumed sessions.
- **`acceptId`** authorizes one exact SPIFFE ID. A verifier can't be combined with `acceptedSpiffeIdsSupplier` or `acceptAnySpiffeId`: `getSslContext` throws `IllegalArgumentException`, so a mixed configuration fails at startup.
- **`initTimeout`** makes `newSource` fail with `X509SourceException` if no SVID arrives in time. Without it, `newSource` can wait indefinitely (see [Running against SPIRE](#running-against-spire)).
- **`maxConnectionAge` and `maxConnectionAgeGrace`** bound how long a connection keeps the identities of its handshake (see [SVID rotation](#svid-rotation)).
- **Startup failure.** If a step after `newSource` fails, for example because the port is in use, the snippet closes the source and rethrows the original failure, with any failure to close attached as suppressed. Otherwise the source's Workload API connection and its threads would stay open. Once the server has started, [`stop`](#shutdown) closes the source.

## Client

The client runs in its own process, with its own source and SVID. It builds its context as the [server](#server) does, accepts the server's SPIFFE ID, and its `JdkSslContext` uses `isClient` `true` and `ClientAuth.NONE`:

```java
DefaultX509Source clientSource = DefaultX509Source.newSource(X509SourceOptions.builder()
        .initTimeout(Duration.ofSeconds(30))
        .build());
ManagedChannel channel;
try {
    SSLContext clientTls = SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
            .x509Source(clientSource)
            .spiffeIdVerifier(SpiffeIdVerifier.acceptId(SpiffeId.parse("spiffe://example.org/server")))
            .build());

    ApplicationProtocolConfig alpn = new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, ApplicationProtocolNames.HTTP_2);

    channel = NettyChannelBuilder.forAddress("localhost", 50051)
            .sslContext(new JdkSslContext(clientTls, true, null, IdentityCipherSuiteFilter.INSTANCE, alpn,
                    ClientAuth.NONE, null, false))
            .build();
} catch (Throwable e) {
    try {
        clientSource.close(); // no channel was built, so nothing else uses the source
    } catch (RuntimeException closeFailure) {
        e.addSuppressed(closeFailure);
    }
    throw e;
}
```

As in the server, a failure after `newSource` closes the source. A rejected handshake can surface as `Status.UNAVAILABLE` on the client. That status alone doesn't identify the cause.

## Shutdown

Each workload stops its server or channel first, and closes its source last. Handshakes read from the source, and a closed `DefaultX509Source` throws `IllegalStateException`, so any later handshake fails. Call `stop(server, serverSource)` in the [server](#server), or `stop(channel, clientSource)` in the [client](#client), where the workload shuts down, for example in a shutdown hook. Each bounds both waits and closes the source even if gRPC hasn't terminated:

```java
static void stop(Server server, DefaultX509Source serverSource) {
    try {
        server.shutdown();
        if (!server.awaitTermination(30, TimeUnit.SECONDS)) {
            server.shutdownNow();
            if (!server.awaitTermination(5, TimeUnit.SECONDS)) {
                System.err.println("gRPC server did not terminate");
            }
        }
    } catch (InterruptedException e) {
        server.shutdownNow();
        Thread.currentThread().interrupt();
    } finally {
        serverSource.close();
    }
}

static void stop(ManagedChannel channel, DefaultX509Source clientSource) {
    try {
        channel.shutdown();
        if (!channel.awaitTermination(30, TimeUnit.SECONDS)) {
            channel.shutdownNow();
            if (!channel.awaitTermination(5, TimeUnit.SECONDS)) {
                System.err.println("gRPC channel did not terminate");
            }
        }
    } catch (InterruptedException e) {
        channel.shutdownNow();
        Thread.currentThread().interrupt();
    } finally {
        clientSource.close();
    }
}
```

The two methods differ only in type, because `Server` and `ManagedChannel` share no interface. `DefaultX509Source.close()` declares no checked exception, but `X509Source` extends `Closeable`, so code that holds the source as an `X509Source` has to handle `IOException` from `close()`.

## Running against SPIRE

Each workload needs a registration entry for its SPIFFE ID, `spiffe://example.org/server` or `spiffe://example.org/client`, and the Workload API address in its environment:

```sh
export SPIFFE_ENDPOINT_SOCKET=unix:/tmp/spire-agent/public/api.sock
```

`newSource` blocks until the first X.509 update arrives. With neither an `initTimeout` nor the `spiffe.newX509Source.timeout` system property, it can wait indefinitely, for example while the workload isn't registered. See [Configure a timeout for X509Source initialization](../java-spiffe-core/README.md#configure-a-timeout-for-x509source-initialization).

## SVID rotation

What a connection presents and checks depends on its handshake:

- **Full handshake.** Each side presents the SVID its source holds at that moment, and checks the peer against the source's current bundles and its SPIFFE ID verifier. New connections use rotated material without a restart.
- **Resumed session.** No certificates are exchanged, and each side keeps the identities of the original full handshake. java-spiffe checks the peer's original certificate chain again against the current bundles, its validity period and the verifier, and rejects a peer that no longer passes. Whether a connection resumes is the JDK's decision: after the client's SVID rotates, its next connection can still resume a session made with the previous SVID. See [Validate the peer on resumed sessions](../java-spiffe-provider/README.md#validate-the-peer-on-resumed-sessions).
- **Open connections.** An established connection keeps its handshake's identities until it closes. With `maxConnectionAge` and `maxConnectionAgeGrace` set on the server, as in [Server](#server), gRPC moves new calls to a new connection and cancels calls still running after the grace period. gRPC adds up to ±10% jitter to the age, so treat the two values as an approximate bound. Without a grace period, a long-running call keeps the old connection open indefinitely.

On JDK 8 to 25, a client can [deadlock in the SunJSSE session cache](../CHANGELOG.md#0100---2026-12-11) after an SVID rotation.

## Testing without SPIRE

Tests can run the real server and client on localhost, with an in-memory `X509Source` in place of `DefaultX509Source` and SVIDs from a test CA.

### An in-memory source and a test CA

`X509Source` has three methods. Hold the current values in references, so a test can rotate them:

```java
/** An X509Source that holds one SVID and one bundle in memory. Test use only. */
final class InMemoryX509Source implements X509Source {
    private final AtomicReference<X509Svid> svid;
    private final AtomicReference<X509Bundle> bundle;

    InMemoryX509Source(X509Svid svid, X509Bundle bundle) {
        this.svid = new AtomicReference<>(svid);
        this.bundle = new AtomicReference<>(bundle);
    }

    void rotate(X509Svid newSvid, X509Bundle newBundle) {
        svid.set(newSvid);
        bundle.set(newBundle);
    }

    @Override public X509Svid getX509Svid() { return svid.get(); }

    @Override public X509Bundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        X509Bundle current = bundle.get();
        if (!current.getTrustDomain().equals(trustDomain)) {
            throw new BundleNotFoundException("no bundle for " + trustDomain);
        }
        return current;
    }

    @Override public void close() { }
}
```

java-spiffe checks the X.509-SVID leaf profile when it parses an SVID and when it validates a peer. A leaf must have exactly one URI SAN, the SPIFFE ID, with a path, and the `digitalSignature` key usage. It must not be a CA and must not have `keyCertSign` or `cRLSign`. Other key usages and SAN types are allowed. The CA certificate is a CA with `keyCertSign`.

A minimal test CA, with Bouncy Castle (`org.bouncycastle:bcpkix-jdk18on`) as a test dependency. `Set.of` needs Java 9 or later; java-spiffe itself runs on Java 8.

```java
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/** A throwaway CA for one trust domain. Test use only. */
final class TestCa {
    /** Shared by every TestCa, so each certificate in the JVM gets a different serial number. */
    private static final AtomicLong SERIALS = new AtomicLong();

    private final String trustDomain;
    private final KeyPair key = newKey();
    final X509Certificate certificate;

    TestCa(String trustDomain) throws Exception {
        this.trustDomain = trustDomain;
        X500Name name = new X500Name("CN=" + trustDomain + ",O=Test");
        certificate = sign(name, key.getPrivate(), name, key.getPublic(), true,
                KeyUsage.keyCertSign, null);
    }

    X509Bundle bundle() {
        return new X509Bundle(TrustDomain.parse(trustDomain), Set.of(certificate));
    }

    /** Issues a leaf with one URI SAN, no CA flag and only digitalSignature. */
    X509Svid issue(String spiffeId) throws Exception {
        KeyPair leafKey = newKey();
        X500Name issuer = X500Name.getInstance(certificate.getSubjectX500Principal().getEncoded());
        X509Certificate leaf = sign(issuer, key.getPrivate(), new X500Name("O=Test"), leafKey.getPublic(), false,
                KeyUsage.digitalSignature,
                new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId)));
        return X509Svid.parseRaw(leaf.getEncoded(), leafKey.getPrivate().getEncoded());
    }

    private static KeyPair newKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static X509Certificate sign(X500Name issuer, PrivateKey issuerKey, X500Name subject,
                                        PublicKey subjectKey, boolean ca, int keyUsage,
                                        GeneralNames san) throws Exception {
        Instant now = Instant.now();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer,
                BigInteger.valueOf(SERIALS.incrementAndGet()), Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(3600)), subject, subjectKey)
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(ca))
                .addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
        if (san != null) {
            builder.addExtension(Extension.subjectAlternativeName, false, san);
        }
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)));
    }
}
```

Take the issuer from the CA's encoded subject, as `issue` does. Rebuilding it with `new X500Name(certificate.getSubjectX500Principal().getName())` reverses the order of a multi-attribute name, so the chain no longer validates.

### Run the server and client in one test

This test runs the [server](#server) and [client](#client) in one JVM, with the [in-memory source and test CA](#an-in-memory-source-and-a-test-ca) above. Give each side its own source, with an SVID for its SPIFFE ID from the same CA. One source presents one SVID, so a shared source can't satisfy both `acceptId` verifiers. The sources are declared as `InMemoryX509Source` so that the test can call `rotate`.

```java
TestCa ca = new TestCa("example.org");
InMemoryX509Source serverSource = new InMemoryX509Source(ca.issue("spiffe://example.org/server"), ca.bundle());
InMemoryX509Source clientSource = new InMemoryX509Source(ca.issue("spiffe://example.org/client"), ca.bundle());

SSLContext serverTls = SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
        .x509Source(serverSource)
        .spiffeIdVerifier(SpiffeIdVerifier.acceptId(SpiffeId.parse("spiffe://example.org/client")))
        .build());
SSLContext clientTls = SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
        .x509Source(clientSource)
        .spiffeIdVerifier(SpiffeIdVerifier.acceptId(SpiffeId.parse("spiffe://example.org/server")))
        .build());

ApplicationProtocolConfig alpn = new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, ApplicationProtocolNames.HTTP_2);

Server server = NettyServerBuilder.forPort(0)
        .addService(greeterService)
        .sslContext(new JdkSslContext(serverTls, false, null, IdentityCipherSuiteFilter.INSTANCE, alpn,
                ClientAuth.REQUIRE, null, false))
        .build()
        .start();
try (AutoCloseable stopServer = () -> server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS)) {
    ManagedChannel channel = NettyChannelBuilder.forAddress("localhost", server.getPort())
            .sslContext(new JdkSslContext(clientTls, true, null, IdentityCipherSuiteFilter.INSTANCE, alpn,
                    ClientAuth.NONE, null, false))
            .build();
    try (AutoCloseable stopChannel = () -> channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS)) {
        // Calls through a stub on channel.
    }
}
```

The try-with-resources blocks shut down the channel and then the server whether the calls pass or fail, so a failing test doesn't leave the server listening. If a shutdown also fails, for example with `InterruptedException`, its exception is attached to the test's failure as suppressed instead of replacing it. The in-memory sources hold nothing to close. With `-Xlint:try`, javac warns that `stopServer` and `stopChannel` aren't referenced in their blocks; if your build treats warnings as errors, add `@SuppressWarnings("try")` to the test method.

### Test the authorization decision

In the [one-JVM test](#run-the-server-and-client-in-one-test), a test that a client with `spiffe://example.org/other` is rejected passes for any failure that closes the connection, including a certificate the test built wrongly. To show that the SPIFFE ID check is what rejects it:
- **Add a control.** The same `other` SVID succeeds against a server that accepts `spiffe://example.org/other`.
- **Assert that the server's handler never ran** for the rejected call.

## Advanced: test resumed sessions

This section builds on the [one-JVM test](#run-the-server-and-client-in-one-test). The peer is validated on resumed sessions by default. To test it, first establish the original connection. Then change the server's trust or authorization: remove the client's CA from the server's bundle, or stop accepting the client's SPIFFE ID. Finally, reconnect, and verify both that the connection resumed and that it's rejected.

For the second connection to resume:
- **Reuse the client's `SSLContext`.** Its session cache holds the ticket. With gRPC, call `channel.enterIdle()` to close the channel's connection, then make the next call on the same channel. A new channel on the same client context can also resume; a new client `SSLContext` does a full handshake. Reusing the context makes resumption possible, not certain: the JDK decides, and a session that has expired or left the cache gives a full handshake.
- **Connect to the same server** with the same server context.
- **Keep the server's SVID unchanged between the two connections.** Change the server's bundle or the SPIFFE IDs it accepts instead. A JDK 25.0.1 server was observed to refuse session tickets issued under its previous certificate, so the reconnect was a full handshake; JDK 22 resumed in the same case. This is observed JDK behavior, not a java-spiffe guarantee.

Reconnecting after a client SVID rotation can trigger the [SunJSSE session-cache deadlock](../CHANGELOG.md#0100---2026-12-11).

A rejection test passes whether the rejection comes from a full handshake or from peer validation on a resumed session, so confirm the resumption itself:
- **Accepted connection.** Compare the server session's `getCreationTime()` across the two connections, for example from `Grpc.TRANSPORT_ATTR_SSL_SESSION` in a server interceptor. With SunJSSE, a resumed session was observed to keep the original creation time (JDK 25.0.1).
- **Rejected connection.** No call reaches the server, so an interceptor records nothing. Look for `Resuming session` in the server's handshake debug output (`-Djavax.net.debug=ssl:handshake`). JDK 25.0.1 was observed to log it before java-spiffe rejects the peer.
- Don't compare session ids: in TLS 1.3 they don't identify a resumed session.

Finally, check that the test depends on that validation with a mutation. `revalidatePeerOnHandshake(false)` turns off peer validation on resumed sessions: a resumed peer is then accepted without being checked against the current bundles, its validity period or the SPIFFE ID verifier. Use it only as this test-only mutation, not in the server or client above. Run the test once with it in both `SslContextOptions`. If the connection resumes, it's then accepted, so the assertion that it's rejected must fail. If the test still passes, either no connection resumed or the test changed nothing the validation would catch.

## Checklist

- [ ] `io.grpc` artifacts at the version java-spiffe is built against, unless you have tested another, with imports adapted if you use `grpc-netty-shaded`.
- [ ] A transport module for every platform you run on.
- [ ] Both sides use `JdkSslContext` around `SpiffeSslContextFactory` contexts, with `acceptId` for the peer's exact SPIFFE ID.
- [ ] An `initTimeout` on each `DefaultX509Source`.
- [ ] `maxConnectionAge` and `maxConnectionAgeGrace` on the server, to bound how long a connection keeps its handshake's identities.
- [ ] Each workload owns its source: it closes the source if startup fails, and otherwise last, after a bounded shutdown of its server or channel.
- [ ] Tests: an authorized call, and a rejected `other` client with a control. If you test resumption, confirm that the connection resumed, and that the test fails when peer validation on resumed sessions is turned off with the test-only `revalidatePeerOnHandshake(false)`.

## Appendix: imports and checked exceptions

The snippets use these imports. `SslContextOptions` and `X509SourceOptions` are nested classes. With `grpc-netty-shaded`, add the `io.grpc.netty.shaded.` prefix to the `io.grpc.netty` and `io.netty` imports. The test CA lists its own imports.

```java
import io.grpc.BindableService;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.NettyServerBuilder;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.IdentityCipherSuiteFilter;
import io.netty.handler.ssl.JdkSslContext;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.provider.SpiffeIdVerifier;
import io.spiffe.provider.SpiffeSslContextFactory;
import io.spiffe.provider.SpiffeSslContextFactory.SslContextOptions;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.DefaultX509Source.X509SourceOptions;
import io.spiffe.workloadapi.X509Source;

import javax.net.ssl.SSLContext;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
```

`greeterService` is a `BindableService`, for example a subclass of a generated `GreeterGrpc.GreeterImplBase`. The checked exceptions the snippets don't handle:
- `DefaultX509Source.newSource`: `SocketEndpointAddressException` and `X509SourceException`.
- `SpiffeSslContextFactory.getSslContext`: `NoSuchAlgorithmException` and `KeyManagementException`.
- `Server.start()`: `IOException`.
- The test's `AutoCloseable` resources: `Exception`.
- `TestCa`'s constructor and `issue`: `Exception`.
