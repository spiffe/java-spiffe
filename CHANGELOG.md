# Changelog

## [Unreleased]

### Changed

* Log a lost Workload API stream at `WARNING` once per outage and cause (the gRPC status code), instead of a `SEVERE` stack trace for every attempt. Repeated failures are logged at `FINE` and the recovery at `INFO`. A stream that the server completes, until now logged at `INFO`, counts as lost. An error that ends the watch is still logged at `SEVERE`. If you alert on `SEVERE` to detect a lost agent, also alert on `WARNING` from `io.spiffe.workloadapi.StreamObservers`. It isn't repeated while the agent stays down ([#572](https://github.com/spiffe/java-spiffe/pull/572)).

### Fixed

* Keep updates arriving when `ClientOptions.executorService` is a small fixed pool. Over `unix:`, each reconnect or failed connection attempt could occupy another of its threads, up to two per CPU core. Once none was left for callbacks, updates stopped without an error, and sources kept serving their last SVID and bundles. Each client now occupies one thread for its connection, so a pool of two is enough for one client. The default executor wasn't affected.
* Keep Workload API watches running when a `java.util.logging` filter or handler throws an `Exception` while the client, a source or `KeyStoreHelper` logs. The exception used to end the watch, often without calling `Watcher.onError`, so `DefaultX509Source`, `DefaultJwtSource` and `CachedJwtSource` kept serving their last SVID or bundles, and `newSource()` without a timeout could block forever. It could also make `DefaultWorkloadApiClient.close()` throw. An exception thrown by a `Watcher` still ends its watch ([#572](https://github.com/spiffe/java-spiffe/pull/572)).
* Keep the KeyStore and TrustStore files of `java-spiffe-helper` loadable when there is no space for the new content or the thread that delivers the update is interrupted. The files were emptied before each write, so a full disk left them cut off and, on Java 8, an interrupt left them empty, and the helper couldn't load them after a restart. A file that can't grow is now cut back to its old content, and an interrupt of that thread no longer fails the write. Files are still written in place: a crash, an I/O error while the old content is being overwritten, or a failed cleanup can leave a file that doesn't load ([#572](https://github.com/spiffe/java-spiffe/pull/572)).

## [0.10.1] - 2026-12-17

### Fixed

* Keep `watchX509Context`, `watchX509Bundles` and `watchJwtBundles` active when an update fails conversion with an unchecked exception, for example an X.509-SVID whose key algorithm is neither RSA nor EC. The update is now reported to `onError` with the watch's checked exception, like other rejected updates, instead of ending the watch with a `Cancelling` error ([#555](https://github.com/spiffe/java-spiffe/pull/555)).
* Reject schemes that match `spiffe` only under Unicode case mapping, such as `ſpiffe` (U+017F) or `spİffe` (U+0130), in `SpiffeId.parse`. This also applies to `TrustDomain.parse` and to JWT-SVID subjects. ASCII uppercase and mixed-case schemes are still accepted, and X.509-SVID URI SANs are unchanged ([#560](https://github.com/spiffe/java-spiffe/pull/560)).
* Close the stream and connection of every watch in `DefaultWorkloadApiClient.close()`, which sources call when they created their client. The transport could process a watch's cancellation after the client had shut down its executors, most likely under load or while other gRPC channels shut down, and the cancellation was then lost. Over `tcp:` the stream and connection stayed open until the JVM exited, accumulating in applications that recreate sources or clients. Over `tcp:` and `unix:`, the watcher never got its terminal `CANCELLED` error. `close()` now waits for the channel to terminate before it shuts down the executors. That normally takes a few milliseconds; after 5 seconds it shuts the channel down forcefully, and it returns within about 6 seconds even if the channel hasn't terminated by then ([#561](https://github.com/spiffe/java-spiffe/pull/561)).
* Log the terminal error of a watch that ends after its source is closed at `FINE` instead of `SEVERE` in `DefaultX509Source`, `DefaultJwtSource` and `CachedJwtSource`, so a normal `close()` no longer logs a severe error ([#561](https://github.com/spiffe/java-spiffe/pull/561)).

### Dependencies and build

* Update Nimbus JOSE JWT 10.11 → 10.11.1 ([#559](https://github.com/spiffe/java-spiffe/pull/559)).

### Documentation

* Add a [gRPC mTLS guide](docs/grpc-mtls-guide.md): a server and client that authorize exact SPIFFE IDs and validate the peer on resumed sessions, how SVID rotation reaches open connections, and how to test without SPIRE ([#556](https://github.com/spiffe/java-spiffe/pull/556)).
* Document that `java-spiffe-provider` brings in only the Linux transport, `grpc-netty-linux`, at runtime, how to add the macOS one, and the errors when the running platform's module is missing ([#556](https://github.com/spiffe/java-spiffe/pull/556)).
* Remove the provider README's `GrpcSslContexts` gRPC examples, which don't validate the peer on resumed sessions. Its gRPC section now shows only the setup that does, and links to the gRPC mTLS guide. Documentation only: no runtime or API behavior changes ([#556](https://github.com/spiffe/java-spiffe/pull/556)).

## [0.10.0] - 2026-12-11

### Security

* Fix peer validation being skipped on resumed TLS sessions ([GHSA-w53v-q5q4-h4hc](https://github.com/spiffe/java-spiffe/security/advisories/GHSA-w53v-q5q4-h4hc)). JSSE doesn't call the trust manager when it resumes a session, so a peer that passed once could keep connecting after its SPIFFE ID was no longer accepted, its authority was removed or its SVID expired.

### Breaking changes

* **Peer validation on resumed sessions:** contexts from `SpiffeSslContextFactory` and sockets from `SpiffeSslSocketFactory` now revalidate the peer after the initial handshake of each connection, including when it resumes an existing session, and when a renegotiation establishes a new session. Before application data is exchanged, they validate the peer's certificate chain against the current bundle, check certificate validity and apply the SPIFFE ID policy, and reject a peer that no longer passes. Session resumption stays enabled. To migrate:
  * **Wrapped sockets and engines:** casting them to provider classes such as `sun.security.ssl` types fails. Use the `javax.net.ssl` APIs. `SSLContext.init` on a returned context throws `KeyManagementException`; create a new context instead.
  * **Jetty with ALPN:** Jetty 10 and 12 fail every ALPN handshake on these contexts. Opt out for them.
  * **Verifiers:** a `SpiffeIdVerifier` or `acceptedSpiffeIdsSupplier` can be called more than once per connection and on other threads. Make it safe to repeat and avoid blocking.
  * **Handshake listeners:** on a socket, a `HandshakeCompletedListener` runs on a thread of its own, after the check, with the session that passed it most recently.
  * **SunJSSE server sockets on JDK 13+:** a client that keeps offering a rejected stateless ticket (one from another library, on another TLS provider such as Conscrypt, or one that opted out) can fail to reconnect until its cached session expires. If you serve such clients, run the server JVM with `-Djdk.tls.server.enableSessionTicketExtension=false`. This also applies to the JDK's `HttpsServer` on JDK 17 and 21 with TLS 1.2.
  * **Opting out:** `SslContextOptions.builder().revalidatePeerOnHandshake(false)` restores the previous behavior: resumed sessions are then not checked against the current bundle, validity or SPIFFE ID policy. The no-argument `SpiffeSslSocketFactory` constructor and the public `SslContextOptions` constructors can't opt out.
* **Not covered:** contexts built directly from `SpiffeKeyManager`, `SpiffeTrustManager` or their factories, including the Java Security provider configuration and gRPC contexts from `GrpcSslContexts`, still don't check resumed sessions. For gRPC, use a Netty `JdkSslContext` around a context from `SpiffeSslContextFactory`.
* **Known issue:** after an SVID rotation, a client can deadlock in SunJSSE's session cache (JDK 8 to 25) if a cached session past its timeout is invalidated by another thread at the same moment.

See [Validate the peer on resumed sessions](java-spiffe-provider/README.md#validate-the-peer-on-resumed-sessions) for the details: rechecks, rejection and close behavior, session views, alerts and the full list of limitations.

### Added

* Add the `SslContextOptions` builder method `revalidatePeerOnHandshake(boolean)` and the `isRevalidatePeerOnHandshake()` getter to control peer validation for each new TLS session
* Add `SpiffeIdVerifier.acceptIdPrefix()`, a factory method for verifiers that accept a SPIFFE ID and any SPIFFE ID under its path, matching on path segment boundaries in the same trust domain ([#528](https://github.com/spiffe/java-spiffe/pull/528))
* Add `SpiffeId.fromPath()` to build a SPIFFE ID from a trust domain and a path, and `appendPath()`, `appendSegments()`, `replacePath()` and `replaceSegments()` to derive a SPIFFE ID with an extended or different path in the same trust domain ([#529](https://github.com/spiffe/java-spiffe/pull/529))
* Add the `svidPicker` option to `JwtSourceOptions`, a function that chooses the JWT-SVID that `fetchJwtSvid` returns in `DefaultJwtSource` and `CachedJwtSource` from the JWT-SVIDs that the Workload API returns, for example by hint. Without it, the first JWT-SVID is returned, as before ([#543](https://github.com/spiffe/java-spiffe/issues/543), [#545](https://github.com/spiffe/java-spiffe/pull/545))
* Add a supported extension point for custom Workload API transports: `io.spiffe.workloadapi.internal.GrpcChannelProvider` and `io.spiffe.workloadapi.internal.ManagedChannelWrapper`. They stay in the `internal` package but are kept binary compatible like the public API, and japicmp checks them. Register a single provider in `META-INF/services/io.spiffe.workloadapi.internal.GrpcChannelProvider`, and exclude `grpc-netty-linux`, which `java-spiffe-provider` brings in at runtime ([#549](https://github.com/spiffe/java-spiffe/issues/549), [#551](https://github.com/spiffe/java-spiffe/pull/551))

### Changed

* `DefaultX509Source`, `DefaultJwtSource` and `CachedJwtSource` close only a `WorkloadApiClient` they created themselves. A client supplied through their options is no longer closed on `close()` or when `newSource` fails to initialize the source, so it can be shared between sources and reused after a failed initialization, as in go-spiffe. The watch a non-owning source registered stays on the caller's client until the caller closes it ([#497](https://github.com/spiffe/java-spiffe/issues/497), [#552](https://github.com/spiffe/java-spiffe/pull/552))

* **Workload API client ownership:** A `WorkloadApiClient` supplied through `X509SourceOptions` or `JwtSourceOptions` is no longer closed with the source, so a caller that relied on `close()` shutting it down must now close it itself. This supersedes the 0.9.0 note to use a fresh client when replacing a source: the same client can be reused, and shared between sources

### Fixed

* Reconnect `watchX509Context`, `watchX509Bundles` and `watchJwtBundles` with backoff when the Workload API server completes the stream. A stream that ended without an error used to stop the watch without notifying the watcher, so a source kept serving its last SVID and bundles and never received another rotation. The watcher is notified with an `EOFException` cause when the retry limit is reached or the reconnection cannot be scheduled ([#541](https://github.com/spiffe/java-spiffe/pull/541))
* Reconnect `watchX509Context`, `watchX509Bundles` and `watchJwtBundles` with backoff when the Workload API server ends the stream with `CANCELLED`, for example when it resets the stream while shutting down. Since 0.9.0 every `CANCELLED` status stopped the watch, so callers had to register a new watch themselves; they no longer need to for server-side cancellations. A watch still ends with `CANCELLED` when the client is closed or when the watcher throws while handling an update ([#548](https://github.com/spiffe/java-spiffe/issues/548), [#550](https://github.com/spiffe/java-spiffe/pull/550))
* Refresh the JWT SVIDs cached by `CachedJwtSource` when any of them is past half its lifetime. Only the first SVID in a cached list was checked, so `fetchJwtSvids` could return an SVID with a shorter lifetime than the first one after its half lifetime, or even after it expired ([#537](https://github.com/spiffe/java-spiffe/issues/537), [#538](https://github.com/spiffe/java-spiffe/pull/538))
* Return every JWT-SVID without a hint from `fetchJwtSvids`. JWT-SVIDs with an empty hint were deduplicated as if they shared a hint, so only the first of them was returned. X.509-SVIDs already got this fix in #385 ([#535](https://github.com/spiffe/java-spiffe/issues/535), [#536](https://github.com/spiffe/java-spiffe/pull/536))
* Cancel the pending watch retries of a `DefaultWorkloadApiClient` when it is closed. A retry that was waiting for its backoff delay used to stay scheduled after `close()`, so the retry thread kept the JVM alive until the delay elapsed and then started a call on the closed client. Other tasks on a retry executor supplied through `ClientOptions` are not cancelled ([#546](https://github.com/spiffe/java-spiffe/pull/546))
* Reject an X.509 Context update in `DefaultX509Source` when the `svidPicker` returns null or throws. The source kept a null SVID, so `getX509Svid()` returned null, and an exception from the picker escaped the watcher and cancelled the watch, so later rotations were never applied. The current SVID and bundles are now kept, and `newSource` fails if the first update is rejected ([#539](https://github.com/spiffe/java-spiffe/issues/539), [#540](https://github.com/spiffe/java-spiffe/pull/540))
* Honor sub-second initialization timeouts in `DefaultX509Source`, `DefaultJwtSource` and `CachedJwtSource`. The `initTimeout` option and the `spiffe.newX509Source.timeout` and `spiffe.newJwtSource.timeout` system properties were truncated to whole seconds, so a timeout below one second failed `newSource` immediately ([#530](https://github.com/spiffe/java-spiffe/pull/530))
* Fail `newSource` with `X509SourceException` or `JwtSourceException`, and keep the thread's interrupt status, when the calling thread is interrupted while waiting for the initial update. Without a timeout, `newSource` used to return a source that had no SVID or bundles yet ([#530](https://github.com/spiffe/java-spiffe/pull/530))
* Reject JWT-SVIDs that are not valid yet in `JwtSvid.parseAndValidate` and `JwtSvid.parseInsecure`, and so in `DefaultWorkloadApiClient`, which parses the JWT-SVIDs it fetches and the tokens it validates with `parseInsecure`. The `nbf` (not before) claim was ignored, so a token was accepted before its `nbf` time, which RFC 7519 forbids. As in go-spiffe, up to 60 seconds of clock skew is allowed, so a token is only rejected when its `nbf` time is more than 60 seconds in the future. Tokens without an `nbf` claim, which SPIRE does not set by default, are not affected ([#542](https://github.com/spiffe/java-spiffe/issues/542), [#544](https://github.com/spiffe/java-spiffe/pull/544))

## [0.9.0] - 2026-11-24

### Breaking changes

* **JWT audiences:** Empty expected-audience sets could succeed in 0.8.17. All `JwtSvid.parseAndValidate` and `parseInsecure` overloads now throw `IllegalArgumentException`; supply the audience the application expects (#431).
* **Watch retries:** `CANCELLED`, `UNAUTHENTICATED`, `UNIMPLEMENTED` and `FAILED_PRECONDITION` now terminate watches instead of retrying, stopping automatic reconnection and further rotations. Handle termination and restore the watch after resolving the cause. `INVALID_ARGUMENT` was already terminal; initial `PERMISSION_DENIED` still retries with backoff.

### Upgrade considerations

* **Helper truststores:** Before the first 0.9.0 update, move manually installed certificates that must be retained outside the `<trust-domain>.<ASCII numeric index>` alias pattern. Matching certificates can be deleted even if the Helper did not create them. This risk is separate from stale-authority cleanup (#492).
* **TLS peers:** Previously accepted peer certificates can now fail verification, including with `SpiffeIdVerifier.acceptAny()`. Ensure peers meet the X.509-SVID profile and chain to trusted authorities; custom verifiers now run only after chain validation (#510, #511).
* **Helper failures:** `KeyStoreHelper.run(true)` fails on the first watcher error, including `PERMISSION_DENIED` after startup. The CLI closes its client and exits 1, ending retries; resolve the cause and restart the Helper. Initial `PERMISSION_DENIED` before any update still retries with backoff under the default policy (#488, #491).
* **Native transports:** Upgrade separately pinned `grpc-netty-*` artifacts with core. Custom shaded JARs must preserve `META-INF/services/io.spiffe.workloadapi.internal.GrpcChannelProvider`; supplied platform-specific fat JARs already include it (#108, #523).
* **Recovery:** Direct `WorkloadApiClient.watch*` callers can register a new watch after resolving a terminal failure. Built-in sources log the failure and can keep serving cached material after rotations stop; recreate the source and switch its consumers to resume rotations. Closing the old source closes its client, so use a fresh client for the replacement. Permission denial does not automatically invalidate built-in source caches.

### Added

* Add PEM/JWKS bundle serialization and PEM/DER X.509-SVID serialization (#515).
* Publish `java-spiffe-bom` to align library and transport versions.
* Add `SslContextOptions.spiffeIdVerifier` and `SpiffeIdVerifier.acceptAny()`, `acceptId()`, `acceptOneOf()` and `acceptMemberOf()` factories.
* Add `ClientOptions.retryExecutorService` and `RetryHandler.tryScheduleRetry(Runnable)`, retaining `void scheduleRetry(Runnable)`. Clients close supplied retry executors (#79).

### Changed

* Report post-update `PERMISSION_DENIED` immediately, suppress repeated withdrawal notifications until recovery, and report terminal failures when retries cannot continue (#491).
* Consistently report `X509BundleException` for X.509 bundle watches and wrap invalid trust-domain keys in watch-specific exceptions with their causes preserved. Adjust handlers relying on earlier exception types (#491).
* `DefaultWorkloadApiClient.newClient`, `DefaultX509Source.newSource`, `DefaultJwtSource.newSource` and `CachedJwtSource.newSource` no longer write automatically created clients, executors or defaults into supplied options. Getters may remain `null`; reusing options creates independent default clients and executors. Explicitly configure and retain resources to inspect or share them. `KeyStoreHelper.create` still fills in `keyStoreType`, `keyAlias` and `workloadApiClient` on its options; reusing those options shares the client, which Helper `close()` shuts down (#497).

### Fixed

* Enforce X.509-SVID peer leaf requirements for URI SANs, non-root SPIFFE ID paths, CA flags and key usages. Extract SPIFFE IDs only from URI SANs (#510, #511).
* Validate certificate chains before invoking `SpiffeIdVerifier`; invalid chains no longer reach the callback.
* Validate and normalize trust-domain names using ASCII rules independently of the JVM locale (#496).
* Reject watches on closed clients with `IllegalStateException`.
* Propagate asynchronous source initialization errors; preserve watches after rejected post-initialization updates so later rotations can apply (#486).
* Propagate Helper watch failures through `run`, giving CLI failures exit status 1 (#488).
* Safely publish JWT bundle updates across threads; refresh cached JWT-SVIDs without `iat`, and return `null` from `getIssuedAt()` when absent (#429).
* Preserve sub-second retry delays and report failed retry scheduling.
* Accept bracketed IPv6 Workload API addresses; ignore unsupported JWK types while retaining supported bundle authorities (#512).
* Preserve all current Helper bundle authorities and remove stale indexes and absent trust domains. Prepare replacements in memory and write once per update; serialization failures preserve existing files. In-place I/O failures can still leave partial files, and KeyStore/TrustStore writes remain separate (#490, #492).
* Adopt Helper KeyStore/TrustStore changes in memory only after successful writes, and serialize updates per store. Failed updates no longer leak into later writes or block subsequent updates (#490, #525).
* Remove core/native split packages to support the Java module path (#108, #523).

### Dependencies and build

* Update gRPC 1.80.0 → 1.85.1, Netty 4.2.9.Final → 4.2.17.Final, Nimbus JOSE JWT 10.9 → 10.10 and Commons Lang 3.20.0 → 3.22.0. Use Guava 33.8.0-jre and remove Commons Validator.
* Update Gradle 9.4.1 → 9.9.1, the Protobuf plugin 0.9.6 → 0.10.1 and the Maven publishing plugin 0.35.0 → 0.37.0.
* Add japicmp checks for public/protected core and provider APIs, excluding internal and generated gRPC packages, and verify native Netty version alignment. Java 8 source/target compatibility is unchanged.

### Documentation

* Correct source and JWT examples; document initialization timeouts, serialization, verifier configuration and programmatic provider installation.

## [0.8.17] - 2026-04-20

### Fixed

* Enforce SPIFFE-spec-compliant URI SAN validation for X.509-SVID leaf certificates (#421)
* Require a non-root SPIFFE ID path for X.509-SVID leaf certificates, per the SPIFFE spec (#417)
* Tighten SPIFFE ID path validation and segment construction to match the SPIFFE spec (#420)
* Parse SPIFFE IDs case-insensitively and normalize trust domains to lowercase in accordance with the SPIFFE spec (#416)

### Dependency updates

* Bump grpcVersion from 1.79.0 to 1.80.0 (#414)
* Bump com.nimbusds:nimbus-jose-jwt from 10.8 to 10.9 (#423)
* Bump gradle-wrapper from 9.3.1 to 9.4.1 (#412, #419)


## [0.8.16] - 2026-02-25

### Fixed

* Require `spiffe://` prefix when parsing SPIFFE IDs, tightening scheme validation (#398)
* Ensure atomic snapshot of X.509 SVID and bundles in `DefaultX509Source`, preventing torn reads under concurrency (#397)
* Reject null bundles and empty cached SVID lists in core parsing/cache paths (#399)
* Validate presence of JWT audience claim during parsing (#399)

### Dependency updates

* Bump grpcVersion from 1.77.0 to 1.79.0 (#392, #402)
* Bump com.nimbusds:nimbus-jose-jwt from 10.6 to 10.8 (#395, #409)
* Bump gradle-wrapper from 9.2.1 to 9.3.1 (#400, #401)

### Build

* Simplify Dependabot config and group coupled Gradle dependencies (#403)

## [0.8.15] - 2025-12-23

### Fixed

* Fix X509SVID hint deduplication to apply only to non-empty hints (#385)

### Dependency updates

* Remove lombok and replace all annotations with plain java implementations (#377)
* Bump io.netty:netty-transport-native-kqueue to 4.2.9.Final (#381)
* Bump com.google.protobuf to 0.9.6 (#389)

### Build 

* Upgrade to Gradle 9.2.1 and migrate Shadow plugin (#380)
* Remove deprecations and prep for Gradle 10 (#384)
* Add Makefile (#388)


## [0.8.14] - 2025-12-09

### Dependency updates

* Bump io.netty:netty-transport-native-kqueue to 4.2.7.Final (#358)
* Bump org.projectlombok:lombok to 1.18.42 (#362)
* Bump grpcVersion to 1.77.0 (#369)
* Bump com.nimbusds:nimbus-jose-jwt to 10.6 (#366)
* Bump commons-cli:commons-cli to 1.11.0 (#367)
* Bump commons-validator:commons-validator to 1.10.1 (#375)
* Bump org.apache.commons:commons-lang3 to 3.20.0 (#376)

### Build & publishing

* Migrated artifact publishing from OSSRH to the new Sonatype Maven Central Portal.


## [0.8.13] - 2025-07-15

### Dependency updates

* Bump io.netty:netty-transport-native-kqueue to 4.2.2.Final (#332)
* Bump com.nimbusds:nimbus-jose-jwt to 10.3.1 (#335)
* Bump commons-validator:commons-validator to 1.10.0 (#338)
* Bump org.apache.commons:commons-lang3 to 3.18.0 (#339)

## [0.8.12] - 2025-06-05

### Dependency updates

- Bump grpcVersion to 1.73.0 (#327)
- Bump com.nimbusds:nimbus-jose-jwt to 10.3 (#323)
- Bump io.netty:netty-transport-native-kqueue to 4.2.1.Final (#321)
- Bump com.google.protobuf:protobuf-gradle-plugin to 0.9.5 (#314)
- Bump org.projectlombok:lombok to 1.18.38 (#313)

### Documentation

- Add documentation about sslNegotiation config in java-spiffe-provider (#325)

## [0.8.11] - 2024-11-18

### Fixed

- Fix CRLF newline removal in DER format logic for Windows compatibility (#284)

### Dependency updates

- Bump io.netty:netty-transport-native-kqueue from 4.1.114.Final to 4.1.115.Final (#281)
- Bump com.nimbusds:nimbus-jose-jwt from 9.45 to 9.47 (#285)
- Bump org.projectlombok:lombok from 1.18.34 to 1.18.36 (#286)
 

## [0.8.10] - 2024-11-06

### Dependency updates

- Bump jupiterVersion from 5.11.2 to 5.11.3 (#273)
- Bump grpcVersion from 1.68.0 to 1.68.1 (#276)
- Bump com.nimbusds:nimbus-jose-jwt from 9.41.2 to 9.45 (#278)


## [0.8.9] - 2024-10-09

### Dependency updates

- Bump `com.google.protobuf:protoc` to `3.25.5` (#271)

## [0.8.8] - 2024-10-08

### Dependency updates

- Bump `grpcVersion` from 1.66.0 to 1.68.0 (#262) 
- Bump `io.netty:netty-transport-native-kqueue` from 4.1.113.Final to 4.1.114.Final (#265) 
- Bump `com.nimbusds:nimbus-jose-jwt` from 9.41.1 to 9.41.2 in (#266) 

### Changed

- Updated Gradle to version 8.10.2 (#269)

## [0.8.7] - 2024-09-20

### Dependency updates

- Bump `grpcVersion` from 1.62.2 to 1.66.0 (#248)
- Bump `io.netty:netty-transport-native-kqueue` from 4.1.107.Final to 4.1.113.Final (#260)
- Bump `commons-cli:commons-cli` from 1.6.0 to 1.9.0 (#258)
- Bump `com.nimbusds:nimbus-jose-jwt` from 9.37.3 to 9.41.1 (#259)
- Bump `org.apache.commons:commons-lang3` from 3.14.0 to 3.17.0 (#255)
- Bump `org.projectlombok:lombok` from 1.18.30 to 1.18.34 (#253)
- Bump `commons-validator:commons-validator` from 1.8.0 to 1.9.0 (#251)
- Bump `jupiterVersion` from 5.10.2 to 5.11.0 (#254)

## [0.8.6] - 2024-03-04

### Dependency updates

- Bump `com.google.protobuf:protoc` from 3.25.2 to 3.25.3 (#218)
- Bump `io.grpc:grpc-protobuf`, `io.grpc:grpc-stub`, `io.grpc:grpc-netty`, `io.grpc:grpc-netty-shaded`,
  and `io.grpc:protoc-gen-grpc-java` from 1.61.1 to 1.62.2 (#222)
- Bump `io.netty:netty-transport-native-kqueue` from 4.1.106.Final to 4.1.107.Final (#205)

### CI/CD Improvements

Automated build and publish process via GitHub Actions.

## [0.8.5] - 2024-14-02

### Added

- Docker container and CI workflow for `java-spiffe-helper` (#187)

### Changed

- Updated Gradle to version 8.5 (#201)
- Various enhancements in `java-spiffe-helper` (#199)

### Fixed

- Addressed a Fat Jar Assembly issue. (#198)

### Dependency updates

- Bump `io.grpc:grpc-protobuf` and  `io.grpc:grpc-stub` from 1.54.0 to 1.61.1 (#202)
- Bump `commons-validator:commons-validator` from 1.7. to 1.8.0 (#197)
- Bump `commons-cli:commons-cli` from 1.5.0 to 1.6.0 (#196)
- Bump `com.google.protobuf:protoc` from 3.21.12 to 3.25.2 (#193)
- Bump `io.netty:netty-transport-native-kqueue` from 4.1.91.Final to 4.1.106.Final (#192)
- Bump `org.apache.commons:commons-lang3` from 3.12.0 to 3.14.0 (#189)
- Bump `com.nimbusds:nimbus-jose-jwt` from 9.31 to 9.37.3 (#184)
- Bump `org.projectlombok:lombok` from 1.18.26 to 1.18.30 (#170)
- Bump `com.google.protobuf:protobuf-gradle-plugin` from 0.9.2 to 0.9.4 (#153)

## [0.8.4] - 2023-04-14

### Dependencies updates

- Bump `commons-cli:commons-cli` from 1.4 to 1.5.0 (#124)
- Bump `com.google.osdetector` from 1.6.2 to 1.7.3 (#125)
- Bump `org.apache.commons:commons-lang3` from 3.11 to 3.12.0 (#129)
- Bump `org.projectlombok:lombok` from 1.18.20 to 1.18.26 (#128)

## [0.8.3] - 2023-04-13

### Added

- A `JwtSource` implementation,`CachedJwtSource`, that caches the JWT SVIDs based on their subjects and audiences (#116)
- Support for the `hint` field in the SVIDs retrieved by Workload API client (#114)

