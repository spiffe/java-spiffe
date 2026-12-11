# Java SPIFFE Provider

This module provides a Java Security Provider implementation supporting X.509-SVIDs and methods for
creating `SSLContext` that are backed by the Workload API.

Before upgrading from 0.8.17, review the [0.9.0 upgrade instructions](../CHANGELOG.md#upgrade-considerations), especially the stricter TLS peer
validation and the order in which `SpiffeIdVerifier` is called. Before upgrading from 0.9.0, review the
[0.10.0 breaking changes](../CHANGELOG.md#breaking-changes): SSL contexts now
[validate the peer on resumed sessions](#validate-the-peer-on-resumed-sessions) by default.

## Create an SSL Context backed by the Workload API

To create an `javax.net.ssl.SSLContext` that is backed by the Workload API through a `X509Source`, having the environment variable
` SPIFFE_ENDPOINT_SOCKET` defined with the Workload API endpoint address:

```
    X509Source source = DefaultX509Source.newSource();
    Supplier<Set<SpiffeId>> acceptedSpiffeIds = () -> Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));
    SslContextOptions options = SslContextOptions
            .builder()
            .x509Source(source)
            .acceptedSpiffeIdsSupplier(acceptedSpiffeIds)
            .build();

    SSLContext sslContext = SpiffeSslContextFactory.getSslContext(options);
```

The `SSLContext` is configured with a set of SPIFFE IDs that will be trusted for TLS connections.

    
Alternatively, a different Workload API address can be used by passing it to the `X509Source` creation method.

```
    X509SourceOptions sourceOptions = X509SourceOptions
            .builder()
            .spiffeSocketPath("unix:/tmp/agent.sock")
            .build();

    X509Source x509Source = DefaultX509Source.newSource(sourceOptions);
    Supplier<Set<SpiffeId>> acceptedSpiffeIds = () -> Collections.singleton(SpiffeId.parse("spiffe://example.org/test"));

    SslContextOptions sslContextOptions = SslContextOptions
            .builder()
            .acceptedSpiffeIdsSupplier(acceptedSpiffeIds)
            .x509Source(x509Source)
            .build();

    SSLContext sslContext = SpiffeSslContextFactory.getSslContext(sslContextOptions);
```

See [HttpsClient example](src/test/java/io/spiffe/provider/examples/mtls/HttpsClient.java) that defines a Supplier for providing
the list of SPIFFE IDs from a file.

### Verify peer SPIFFE IDs with a custom verifier

To accept peers by rule instead of from a Supplier of SPIFFE IDs, configure a `SpiffeIdVerifier`. The verifier is
called during each full TLS handshake, after the peer's certificate chain has been verified against the X.509 bundles,
with the peer's SPIFFE ID and certificate chain. Contexts from `SpiffeSslContextFactory` also call it after the
initial handshake of each connection, including one that resumes a session, unless you opt out of
[validating the peer on resumed sessions](#validate-the-peer-on-resumed-sessions). It can therefore be called more
than once for a connection. Throwing a `SpiffeVerificationException` rejects the peer. In the checks after the
handshake, any other exception or error thrown by the verifier also rejects the peer.

`SpiffeIdVerifier` has factory methods for the common cases:

| Factory method                                 | Accepts                                                  |
|------------------------------------------------|----------------------------------------------------------|
| `SpiffeIdVerifier.acceptAny()`                 | any SPIFFE ID                                            |
| `SpiffeIdVerifier.acceptId(spiffeId)`          | only the given SPIFFE ID                                 |
| `SpiffeIdVerifier.acceptIdPrefix(prefix)`      | the given SPIFFE ID and any SPIFFE ID under its path     |
| `SpiffeIdVerifier.acceptOneOf(spiffeIds)`      | any of the given SPIFFE IDs (varargs or a `Collection`)  |
| `SpiffeIdVerifier.acceptMemberOf(trustDomain)` | any SPIFFE ID in the given trust domain                  |

For example, to accept any workload in the `example.org` trust domain:

```
    SslContextOptions options = SslContextOptions
            .builder()
            .x509Source(source)
            .spiffeIdVerifier(SpiffeIdVerifier.acceptMemberOf(TrustDomain.parse("example.org")))
            .build();

    SSLContext sslContext = SpiffeSslContextFactory.getSslContext(options);
```

`acceptIdPrefix` matches the prefix on path segment boundaries, in the trust domain of the prefix. For example,
`acceptIdPrefix(SpiffeId.parse("spiffe://example.org/backend"))` accepts `spiffe://example.org/backend` and
`spiffe://example.org/backend/api`, but not `spiffe://example.org/backend-admin` or `spiffe://other.org/backend/api`.
The prefix must have a path; to accept any SPIFFE ID in a trust domain, use `acceptMemberOf`.

`acceptOneOf` copies the SPIFFE IDs when it is called. To accept a set of SPIFFE IDs that changes over time, use
`acceptedSpiffeIdsSupplier` instead.

For other rules, implement `SpiffeIdVerifier`. For example, to accept the workloads that run as a Kubernetes service
account named `backend`, in any namespace, when the `example.org` trust domain issues SPIFFE IDs in the
`/ns/<namespace>/sa/<service-account>` format:

```
    TrustDomain trustDomain = TrustDomain.parse("example.org");
    Pattern backendServiceAccount = Pattern.compile("/ns/[^/]+/sa/backend");
    SpiffeIdVerifier backendWorkloads = (spiffeId, verifiedChain) -> {
        if (!spiffeId.memberOf(trustDomain) || !backendServiceAccount.matcher(spiffeId.getPath()).matches()) {
            throw new SpiffeVerificationException(
                    String.format("SPIFFE ID %s is not a backend workload of trust domain %s", spiffeId, trustDomain));
        }
    };
```

A `spiffeIdVerifier` cannot be combined with `acceptedSpiffeIdsSupplier` or `acceptAnySpiffeId`: `getSslContext`
throws an `IllegalArgumentException` if the options configure either of them together with a verifier. A
`SpiffeTrustManager` can also be created directly with a `SpiffeIdVerifier`, see
[Configure it programmatically](#configure-it-programmatically).

### Validate the peer on resumed sessions

JSSE can resume an earlier TLS session without calling the trust manager. For this reason, the contexts returned by
`SpiffeSslContextFactory`, and the sockets created by `SpiffeSslSocketFactory`, check the peer after the initial
handshake of each connection by default, including a handshake that resumes an earlier session. Session resumption
remains enabled: JSSE still decides which sessions are resumed. The sockets and engines apply the same bundle,
certificate path, validity period and SPIFFE ID checks to the peer certificate chain of the session before
application data is exchanged. No configuration is needed.

A server checks the client's certificate chain when the session has one. It rejects a session without one only if it
requires client authentication, and accepts an anonymous client otherwise.

To turn this off, set `revalidatePeerOnHandshake(false)`:

```java
SslContextOptions options = SslContextOptions.builder()
        .x509Source(x509Source)
        .spiffeIdVerifier(SpiffeIdVerifier.acceptMemberOf(TrustDomain.parse("example.org")))
        .revalidatePeerOnHandshake(false)
        .build();
SSLContext sslContext = SpiffeSslContextFactory.getSslContext(options);
```

**Without re-validation, a resumed connection is not checked against the current X.509 bundles, certificate validity
period or SPIFFE ID policy: it relies on the checks made when the session was first established.** A peer that was
accepted once can keep resuming after it is no longer accepted by the SPIFFE ID policy, after the authority that
issued its certificate is removed from the bundle, or after its certificate expires. Opt out only if that is
acceptable.

What opting out gives you:

* The context, sockets, server sockets and engines are those of the TLS provider, so code can cast them to provider
  classes, and the context can be initialized again.
* The checks run only during full handshakes, so the verifier is not called for resumed ones.
* A resumed handshake does not pay for the extra checks. Their cost depends on the JDK and key type.

With re-validation, which is the default:

* The returned sockets, server sockets and engines wrap those of the TLS provider, so code that casts them to provider
  classes does not work. The context cannot be initialized again: `SSLContext.init` throws a `KeyManagementException`.
* Libraries that check the class of the engine do not work with it. Jetty 10 and 12 negotiate ALPN only with
  engines of the JDK, so an HTTP/2 or other ALPN connector on this context fails every TLS handshake. Opt out for
  Jetty servers and clients that use ALPN.
* The checks can run more than once for a connection, so a verifier must not depend on the number of calls. For
  example, a full handshake is checked by the trust manager and again afterwards. The checks run on the thread
  that performs the handshake or calls `wrap` or `unwrap`, which can be an event loop, or, on a socket, on the
  thread that delivers handshake events or that calls `getSession()`, `startHandshake()` or a write.
* On a socket, a second explicit `startHandshake()` runs the checks again and closes the socket on rejection. It
  checks the current session before the TLS provider starts the new handshake, so a peer that is no longer accepted
  is rejected at once, even if the provider's handshake would have to wait for the peer, for example behind a write
  that is blocked because the peer does not read. When the provider returns, a session that its handshake installed
  is checked too; with SunJSSE the new handshake usually completes later, inside a read or a write, and is checked
  there. A session is checked against the client authentication requirement of its own handshake, so requiring
  client authentication and calling `startHandshake()` keeps an anonymous session until the renegotiation completes.
  New reads, writes, and `getSession()` calls wait while a check runs. They do not wait for the provider's
  handshake, which can need them to make progress. I/O already admitted to the provider can continue. A rejection is
  recorded at once, and every later call on the socket fails with it. The provider's socket is then closed, and
  SunJSSE's close can wait for a writer that is blocked because the peer does not read, until that writer is
  released. The close runs on one of four threads shared by all sockets, and the rejecting call waits for it only
  briefly; when all four are waiting, the rejecting call closes on its own thread and returns only once its peer
  reads. A thread that rechecks connections in turn can therefore be held up by a peer with several connections it
  does not read: recheck each connection on its own thread if that matters, or set `SO_LINGER` on the socket (JDK 11
  and later), which bounds how long SunJSSE's close waits. Closing the socket while the close runs returns without
  waiting for it. A renegotiation that completes inside a read or a write and establishes a session other than the
  one last checked, such as a TLS 1.2 renegotiation that resumes another session without calling the trust manager,
  is checked before the read returns its data or the write returns, and before listeners and `getSession()` see the
  session. With several reading threads, the check covers the session each read's data arrived under. Writes are
  checked per writing thread: a write is not held back while another thread's read completes a renegotiation, as
  writes stay free during a check. A `HandshakeCompletedListener` is called on a thread of its own, as SunJSSE calls
  it, whichever TLS provider is used: once for each handshake the provider reports, after the check, and not once
  the peer has been rejected or the socket closed: events not yet delivered when the socket closes are dropped. The
  cutoff is when delivery of an event starts: an event whose delivery had started when `close()` was called can
  still reach its listener just after `close()` returns. Its event carries the session that passed the check most
  recently, so a listener never receives a session that has not passed the check. A renegotiation that keeps the
  checked session object is not checked again.
* On an engine, the checks run once for each new session: when the engine reports that a handshake finished, or
  before the session's first application data. A TLS 1.3 KeyUpdate or session ticket keeps the session and is not
  checked again. A renegotiation that establishes a new session is checked. Until a session has passed the check,
  including during the initial handshake, the engine's `getSession()` returns an unverified `ExtendedSSLSession`
  view. It keeps the buffer sizes, the protocol and the requested server names, withholds identities, and rejects
  `putValue`. `getHandshakeSession()` returns such a view during a handshake, on sockets too, and `null` during the
  check. Application data is held back pending the check and discarded on rejection.
* Whether a TLS 1.2 renegotiation that resumes the current session is checked again depends on the JDK. On JDK 8 and
  11 it keeps the session object and is not. From JDK 13 on, a server with stateless session tickets installs a new
  session object, which is checked.
* When a resumed handshake is rejected, the peer does not receive a certificate alert. A server engine makes the
  TLS provider queue a fatal `bad_record_mac` alert, because a client drops a session on a fatal alert but not when
  the connection only closes. The `wrap` or `unwrap` that rejects the peer throws and returns no alert bytes: as the
  `SSLEngine` contract asks, call `wrap` again after the failure and send what it produces, as Netty does, or the
  alert is never sent and the client keeps the session. Other rejections only close the connection.
* With SunJSSE, a client drops cached sessions negotiated with a certificate other than its current SVID as soon as a
  connection resumes one. After a rotation, the next connection still resumes with the old SVID, and the server
  accepts it while that SVID is valid (once it has expired, the resumption is rejected instead). That connection
  drops the session, and the one after presents the new SVID in a full handshake. A server cannot make a client drop
  a session ticket: a client that kept resuming with an expired SVID would be rejected on every attempt.
  Dropping a session also removes the cached entry for its server's host and port, which can hold a session already
  negotiated with the new SVID, so a rotation can cost one more full handshake. A connection looks for outdated
  sessions in the cache after its handshake. A socket looks once more when its first read returns; an engine looks on
  each handshake event, such as a session ticket or a KeyUpdate, until application data arrives. A client on another
  TLS provider can behave like one that opted out: with Conscrypt 2.10.0, it keeps resuming with the old SVID.
  Looking through the cache uses `SSLSessionContext.getIds()`, and in SunJSSE, JDK 8 to 25, that call can deadlock:
  it invalidates sessions whose timeout has passed while it holds the cache's lock, and invalidating a session takes
  the session's lock and then the cache's. These contexts never run two of their own lookups or invalidations at
  once, but SunJSSE also invalidates a timed-out session itself, for example when a handshake finds it in the cache,
  and that can meet a lookup. It needs a session past its timeout (24 hours by default) that is still cached, an
  SVID rotation, and a reconnect that finds that session at the same moment. Any code that calls `getIds()` on a
  client session cache has the same exposure; a client that opts out does not look through the cache.

**Server sockets and clients that keep rejected sessions.** A server socket cannot send that alert, and the JDK's
`HttpsServer` on JDK 17 and 21 does not send it on TLS 1.2. From JDK 13 on, a SunJSSE server issues stateless session
tickets, which a rejection cannot revoke. When a resumed session is rejected, for example because the client's SVID
expired, a client that does not drop the session on its own is rejected on every connection until the session
expires from its cache, after 24 hours by default in SunJSSE. Such clients are those not built on these contexts,
clients of these contexts that opted out with `revalidatePeerOnHandshake(false)`, and clients on another TLS
provider, such as Conscrypt 2.10.0. To prevent this, run such servers, `HttpsServer` included, with this system
property:

```
-Djdk.tls.server.enableSessionTicketExtension=false
```

The server then keeps sessions in its own cache, the rejection removes the session, and the client's next connection
uses a full handshake. The property applies to every TLS server in the JVM that uses SunJSSE. It is not needed for
server engines whose callers wrap again after a rejection, or when all clients use these contexts on SunJSSE without
opting out.

With the property, or other stateful server session tickets, an application that reads the server session cache
directly through `getServerSessionContext()` can see a resumed session whose check is still pending, or that the
check then rejects. Take the peer identity from the connection's socket or engine instead.

The setting covers only one side of a connection. Each side that must check its peer needs re-validation.

**Only `SpiffeSslContextFactory` and `SpiffeSslSocketFactory` do this.** An `SSLContext` or TLS library configured
directly with `SpiffeKeyManagerFactory`, `SpiffeTrustManagerFactory`, `SpiffeKeyManager` or `SpiffeTrustManager` does
not validate the peer on resumed sessions. This includes
[the Java Security architecture setup](#plug-java-spiffe-provider-into-java-security-architecture), such as the
[Tomcat connector](#configure-a-tomcat-connector), and
[gRPC SSL contexts](#with-key-and-trust-managers-and-grpcsslcontexts) built from key and trust managers, with either of
Netty's TLS providers. For gRPC, use a [`JdkSslContext` around a factory context](#create-mtls-grpc-server-and-client).

A session timeout set through `SSLSessionContext.setSessionTimeout` is not an equivalent control. In tests with
SunJSSE on JDK 17, 21 and 25, a server's timeout did not limit how long a client could keep resuming with session
tickets.

## Plug Java SPIFFE Provider into Java Security architecture

> Resumed TLS sessions are not validated again in this setup. See
> [Validate the peer on resumed sessions](#validate-the-peer-on-resumed-sessions).

Java Security Providers are configured in the master security properties file `<java-home>/jre/lib/security/java.security`. 

The way to register a java security provider is by specifying the custom `Provider` subclass name and the priority in the 
following format:

```
security.provider.<n>=<className>
```

This declares a provider, and specifies its preference order `n`.

#### Java 8
For installing the JAR file containing the provider classes as a bundled extension in the java platform, 
copy `build/libs/java-spiffe-provider-<version>-all-linux-x86_64.jar` to `<java-home>/jre/lib/ext`.

In the case of testing the provider in Mac OS, the name of the jar will be `java-spiffe-provider-<version>-all-osx-x86_64.jar`.

#### Java 9+ 

The `java-spiffe-provider` jar should be on the classpath.

#### Class loading

The JDK loads the providers listed in the security properties with the system class loader, and silently skips a
provider that it cannot load. A `java-spiffe-provider` jar that is only visible to a class loader created by the
application is therefore not found, for example when it is packaged inside a Spring Boot executable jar (`BOOT-INF/lib`)
or a web application archive (`WEB-INF/lib`). Requesting a `Spiffe` algorithm then fails with errors such as
`java.security.KeyStoreException: Spiffe not found`. In that case,
[install the provider programmatically](#install-the-provider-programmatically).

To check whether the provider was loaded, start the JVM with `-Djava.security.debug=jca`: the JDK logs an
`Error loading` message for `io.spiffe.provider.SpiffeProvider` when it cannot load it.

### Extend `java.security` properties file

The master security properties file can be extended. Create a file `java.security` with the following content:
```
# Add the spiffe provider, change the <n> for the correct consecutive number
security.provider.<n>=io.spiffe.provider.SpiffeProvider

# Configure the default KeyManager and TrustManager factory algorithms 
ssl.KeyManagerFactory.algorithm=Spiffe
ssl.TrustManagerFactory.algorithm=Spiffe

# The list of spiffeIDs that will be authorized, separated by a pipe character
ssl.spiffe.accept=spiffe://example.org/workload | spiffe://example.org/workload2 | spiffe://example2.org/workload
```

In this `java.security` file: 

* replace `<n>` following the order of the `# List of Providers` in the master file. 
It must be the number that follows the last provider in that list: the JDK stops reading providers at the first
missing number, so a provider declared after a gap is ignored.

* replace the value of the custom property `ssl.spiffe.accept` with the SPIFFE IDs of the workloads that are 
allowed to connect, separated by the pipe character.
***If the property is not present or if it's empty, no SPIFFE ID will be authorized.*** 

To pass your custom security properties file through the command line via system property when starting the JVM:

```
-Djava.security.properties=<path to java.security>
```

The properties defined in your custom properties file will override the properties in the master file. 

The property `ssl.spiffe.accept` can also be defined through a System property passed as `-Dssl.spiffe.accept=`;

#### Accept all SPIFFE IDs

By default, only the SPIFFE IDs defined in the property `ssl.spiffe.accept` are accepted for a TLS connection. Thus,
if the property is empty or not defined, no SPIFFE ID will be accepted. To accept all SPIFFE IDs it should be used
the property `ssl.spiffe.acceptAll` and set as `true` in the Security properties file:

```
ssl.spiffe.acceptAll=true
```

or through a System property: `-Dssl.spiffe.acceptAll=true`.

It can also be configured when the SSL Context is created programmatically setting as `true` the option `acceptAnySpiffeId` 
in the `SslContextOptions`:

```
SslContextOptions sslContextOptions = SslContextOptions
            .builder()
            .x509Source(x509Source)
            .acceptAnySpiffeId()
            .build();

SSLContext sslContext = SpiffeSslContextFactory.getSslContext(sslContextOptions);
```

#### Configure Workload API Socket Endpoint

The socket endpoint can be configured defining an environment variable named `SPIFFE_ENDPOINT_SOCKET`: 

```
export SPIFFE_ENDPOINT_SOCKET=/tmp/agent.sock
``` 

### Install the provider programmatically

The provider can also be registered at runtime, which works regardless of the class loader that loads the
`java-spiffe-provider` jar:

```
    SpiffeProvider.install();
```

`SpiffeProvider.install()` adds the provider at the end of the list of providers, unless a provider named `Spiffe` is
already registered, so it can also be used together with the `security.provider.<n>` entry.
Call it during application startup, before any code requests a `Spiffe` `KeyStore`, `KeyManagerFactory` or
`TrustManagerFactory`, for example before an embedded web server configured with the `Spiffe` KeyStore type starts.

The properties described above, such as `ssl.KeyManagerFactory.algorithm`, `ssl.TrustManagerFactory.algorithm` and
`ssl.spiffe.accept`, are still read when the provider is installed this way.

## Use Cases

### Connect to Postgres DB using TLS and the SPIFFE SslSocketFactory 

A Java app can connect to a Postgres DB using TLS and authenticate itself using certificates provided by SPIRE through
the SPIFFE Workload API. To enable this functionality, there's a custom `SSLSocketFactory` implementation that injects a 
custom `SSLContext` that uses the SPIFFE `KeyStore` and a `TrustStore` implementations to obtain certificates and bundles
from a SPIRE Agent, keep them updated in memory, and provide them for TLS connections.

The URL to connect to Postgres using TLS and Java SPIFFE is as follows:

```
jdbc:postgresql://localhost:5432/postgres?sslmode=require&sslfactory=io.spiffe.provider.SpiffeSslSocketFactory&sslNegotiation=direct
```

The parameter `sslfactory` in the URL configures the Postgres JDBC driver to use the `SpiffeSslSocketFactory` which wraps 
around an SSL Socket with the Java SPIFFE functionality. Additional parameter `sslNegotiation` is needed to instantiate
`SpiffeSslSocketFactory` correct.

The Workload API socket endpoint should be configured through the Environment variable `SPIFFE_ENDPOINT_SOCKET`.

During the connection to a Postgres DB, the server presents its certificate, which is validated using trust bundles
obtained from the SPIFFE Workload API. 
To also validate that the SPIFFE ID presented in the server's certificate is one of a list of expected SPIFFE IDs, 
the property `ssl.spiffe.accept` needs to be configured with the expected SPIFFE IDs separated by commas.  
For example:

```
-Dssl.spiffe.accept=spiffe://domain.test/db-1,spiffe://domain.test/db-2'
```
If this property is not configured, any SPIFFE ID will be accepted in a TLS connection.

### Configure a Tomcat connector

***Prerequisite***: Having the SPIFFE Provider configured through the `java.security`, or
[installed programmatically](#install-the-provider-programmatically).

A Tomcat TLS connector that uses the `Spiffe` KeyStore can be configured as follows: 

```
<Connector
            protocol="org.apache.coyote.http11.Http11NioProtocol"
            port="8443" maxThreads="200"
            scheme="https" secure="true" SSLEnabled="true"
            keystoreFile="" keystorePass=""
            keystoreType="Spiffe"
            clientAuth="true" sslProtocol="TLS"/>
```

### Create mTLS GRPC server and client

gRPC on Netty validates the peer on resumed sessions when its `SslContext` is a Netty `JdkSslContext` built from a
context of `SpiffeSslContextFactory`. TLS then runs on the JDK's provider, with ALPN for `h2`:

```
    X509Source x509Source = DefaultX509Source.newSource();
    SSLContext serverContext = SpiffeSslContextFactory.getSslContext(SslContextOptions.builder()
            .x509Source(x509Source)
            .acceptedSpiffeIdsSupplier(() -> SpiffeIdUtils.toSetOfSpiffeIds("spiffe://example.org/workload-client"))
            .build());

    ApplicationProtocolConfig alpn = new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT, ApplicationProtocolNames.HTTP_2);

    Server server = NettyServerBuilder.forPort(9000)
            .addService(new GreetingServiceImpl())
            .sslContext(new JdkSslContext(serverContext, false, null, IdentityCipherSuiteFilter.INSTANCE, alpn,
                    ClientAuth.REQUIRE, null, false))
            .build();
```

The client does the same with a context that accepts the server's SPIFFE ID:

```
    ManagedChannel channel = NettyChannelBuilder.forAddress("localhost", 9000)
            .sslContext(new JdkSslContext(clientContext, true, null, IdentityCipherSuiteFilter.INSTANCE, alpn,
                    ClientAuth.NONE, null, false))
            .build();
```

[`RealTlsClientsIntegrationTest`](src/integrationTest/java/io/spiffe/provider/RealTlsClientsIntegrationTest.java)
runs this setup against SPIRE.

#### With key and trust managers and `GrpcSslContexts`

> Resumed TLS sessions are not validated again in these examples, with either of Netty's TLS providers (the default,
> OpenSSL, or the JDK's). See [Validate the peer on resumed sessions](#validate-the-peer-on-resumed-sessions).

Prerequisite: Having the SPIFFE Provider configured through the `java.security`, or
[installed programmatically](#install-the-provider-programmatically).

A `GRPC Server` using an SSL context backed by the Workload API:

```
    KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(SpiffeProviderConstants.ALGORITHM);
    TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(SpiffeProviderConstants.ALGORITHM);

    SslContextBuilder sslContextBuilder =
            SslContextBuilder
                    .forServer(keyManagerFactory)
                    .trustManager(trustManagerFactory);

    Server server = NettyServerBuilder.forPort(9000)
            .sslContext(GrpcSslContexts.configure(sslContextBuilder)
                    .clientAuth(ClientAuth.REQUIRE)
                    .build())
            .build();

    server.start();
```

#### Configure it programmatically:

The `SpiffeKeyManager` and `SpiffeTrustManager` can be created without resorting to factories, providing the constructors
with a [X509Source instance](../java-spiffe-core/README.md#x509-source).

```
    // create a new X.509 source using the default socket endpoint address
    X509Source x509Source = DefaultX509Source.newSource();

    // KeyManager gets the X.509 cert and private key from the X.509 SVID source
    KeyManager keyManager = new SpiffeKeyManager(x509Source);

    // TrustManager gets the X509Source and the supplier of the Set of accepted SPIFFE IDs.
    TrustManager trustManager = new SpiffeTrustManager(x509Source, () -> SpiffeIdUtils.toSetOfSpiffeIds("spiffe://example.org/workload-client"));

    SslContextBuilder sslContextBuilder =
            SslContextBuilder
            .forServer(keyManager)
            .trustManager(trustManager);

    Server server = NettyServerBuilder.forPort(9000)
            .addService(new GreetingServiceImpl())
            .sslContext(GrpcSslContexts.configure(sslContextBuilder)
                    .clientAuth(ClientAuth.REQUIRE)
                    .build())
            .build();
``` 

For the client, a `ManagedChannel` would be created using the `SpiffeKeyManager` and `SpiffeTrustManager` for configuring 
the GRPC SSL context, analogous to the config for the Server:

``` 
    X509Source x509Source = DefaultX509Source.newSource();

    KeyManager keyManager = new SpiffeKeyManager(x509Source);

    Supplier<Set<SpiffeId>> acceptedSpiffeIds = () -> SpiffeIdUtils.toSetOfSpiffeIds("spiffe://example.org/workload-server");
    TrustManager trustManager = new SpiffeTrustManager(x509Source, acceptedSpiffeIds);

    SslContextBuilder sslContextBuilder = SslContextBuilder
            .forClient()
            .trustManager(trustManager)
            .keyManager(keyManager)
            .clientAuth(ClientAuth.REQUIRE);
    
    ManagedChannel channel = NettyChannelBuilder.forAddress("localhost", 9000)
            .sslContext(GrpcSslContexts.configure(sslContextBuilder).build())
            .build();
```

### Secure Socket Example:
See [HttpsServer example](src/test/java/io/spiffe/provider/examples/mtls/HttpsServer.java).

## More information 

[Java Platform Security Developer’s Guide](https://docs.oracle.com/en/java/javase/14/security/)

[How to Implement a Provider in the Java Cryptography Architecture](https://docs.oracle.com/en/java/javase/14/security/howtoimplaprovider.html)

[Java PKI Programmer's Guide](https://docs.oracle.com/en/java/javase/14/security/java-pki-programmers-guide.html)
