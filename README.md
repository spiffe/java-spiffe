# Java SPIFFE Library

[![Build Status](https://github.com/spiffe/java-spiffe/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/spiffe/java-spiffe/actions/workflows/build.yml?query=branch%3Amain)
[![Coverage Status](https://coveralls.io/repos/github/spiffe/java-spiffe/badge.svg)](https://coveralls.io/github/spiffe/java-spiffe?branch=main)

Java libraries for [SPIFFE](https://spiffe.io) workload identity: a
[Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) client,
[X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) and
[JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) handling, and a Java Security Provider for
mutual TLS (mTLS).

| Module | What it does |
| --- | --- |
| [java-spiffe-core](java-spiffe-core/README.md) | Fetches X.509-SVIDs, JWT-SVIDs and trust bundles from the Workload API, follows X.509-SVID and bundle rotation, and validates SVIDs |
| [java-spiffe-provider](java-spiffe-provider/README.md) | Java Security Provider and `SSLContext` support for TLS and mTLS. Handles credential rotation in memory, verifies peer certificates, including those of federated trust domains, and enforces your SPIFFE ID policy |
| [java-spiffe-helper](java-spiffe-helper/README.md) | Writes the workload's X.509-SVID and trust bundles to Java KeyStore files on disk and updates them as they rotate |

**Supports Java 8+**

See the [changelog](CHANGELOG.md) for release notes and upgrade considerations.

Download
--------

The JARs can be downloaded from [Maven Central](https://search.maven.org/search?q=g:io.spiffe%20AND%20v:0.10.1).

The dependencies can be added to `pom.xml`

To import the `java-spiffe-provider` component: 
```xml
<dependency>
  <groupId>io.spiffe</groupId>
  <artifactId>java-spiffe-provider</artifactId>
  <version>0.10.1</version>
</dependency>
```
The `java-spiffe-provider` component imports the `java-spiffe-core` component.

To just import the `java-spiffe-core` component:
```xml
<dependency>
  <groupId>io.spiffe</groupId>
  <artifactId>java-spiffe-core</artifactId>
  <version>0.10.1</version>
</dependency>
```

Using Gradle:

Import `java-spiffe-provider`:
```gradle
implementation group: 'io.spiffe', name: 'java-spiffe-provider', version: '0.10.1'
```

Import `java-spiffe-core`:
```gradle
implementation group: 'io.spiffe', name: 'java-spiffe-core', version: '0.10.1'
```

### Bill of Materials (BOM)

The `java-spiffe-bom` artifact manages the versions of all the java-spiffe modules (`java-spiffe-core`,
`java-spiffe-provider`, `java-spiffe-helper`, `grpc-netty-linux`, `grpc-netty-macos` and `grpc-netty-macos-aarch64`),
so they are declared without a version and always stay aligned with each other. This is especially useful for the
platform-specific `grpc-netty-*` runtime modules described in [Native transport modules](#native-transport-modules), whose version must match
the version of `java-spiffe-core`.

Import the BOM in the `dependencyManagement` section of the `pom.xml`:
```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>io.spiffe</groupId>
      <artifactId>java-spiffe-bom</artifactId>
      <version>0.10.1</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>

<dependencies>
  <dependency>
    <groupId>io.spiffe</groupId>
    <artifactId>java-spiffe-provider</artifactId>
  </dependency>
</dependencies>
```

Using Gradle:
```gradle
implementation platform('io.spiffe:java-spiffe-bom:0.10.1')
implementation 'io.spiffe:java-spiffe-provider'
```

### Native transport modules

When using the regular JARs, add the transport module for the runtime platform. If its version is pinned separately,
upgrade it with `java-spiffe-core`. The supplied platform-specific fat JARs already include their transport and
service registration. Core discovers the transport through `ServiceLoader`.

| Platform      | Runtime artifact                           |
|---------------|--------------------------------------------|
| Linux         | `io.spiffe:grpc-netty-linux:0.10.1`         |
| macOS x86_64  | `io.spiffe:grpc-netty-macos:0.10.1`         |
| macOS aarch64 | `io.spiffe:grpc-netty-macos-aarch64:0.10.1` |

For example, on Linux with Gradle:

```gradle
runtimeOnly 'io.spiffe:grpc-netty-linux:0.10.1'
```

The published `java-spiffe-provider` declares only `grpc-netty-linux`, as a runtime dependency. To run on macOS, add
the module for your architecture. You don't need to exclude the Linux one: core uses the first transport whose
platform check passes, so the same build runs on Linux and on macOS.

Without a module for the running platform, what `DefaultX509Source.newSource` throws depends on the classpath and the
endpoint:
* With no transport module at all, for example `java-spiffe-core` alone: `IllegalStateException: No gRPC channel
  provider found on the classpath. Add one of the io.spiffe:grpc-netty-linux, io.spiffe:grpc-netty-macos or
  io.spiffe:grpc-netty-macos-aarch64 modules as a runtime dependency.`
* With only another platform's module, for example `grpc-netty-linux` on macOS: a `unix:` endpoint fails with
  `IllegalStateException: Operating System is not supported.` A `tcp:` endpoint doesn't use the platform's native
  socket support, so it isn't affected.

On macOS aarch64 (Apple silicon), with Maven:

```xml
<dependency>
  <groupId>io.spiffe</groupId>
  <artifactId>grpc-netty-macos-aarch64</artifactId>
  <version>0.10.1</version>
  <scope>runtime</scope>
</dependency>
```

With Gradle:

```gradle
runtimeOnly 'io.spiffe:grpc-netty-macos-aarch64:0.10.1'
```

On macOS x86_64, use `grpc-netty-macos` instead. Not all OpenJDK distributions are aarch64 native: make sure your JDK
also runs natively.

Applications building their own shaded JAR must preserve and merge
`META-INF/services/io.spiffe.workloadapi.internal.GrpcChannelProvider` registrations. For Gradle Shadow, configure
`mergeServiceFiles()`.

#### Custom transports

`io.spiffe.workloadapi.internal.GrpcChannelProvider` is a supported extension point, even though it lives in an
`internal` package. An application or library that needs another transport (for example one provider built on
`grpc-netty-shaded` for every platform) can implement it, return a `ManagedChannelWrapper` from `newChannel`, and
register the class in `META-INF/services/io.spiffe.workloadapi.internal.GrpcChannelProvider` instead of adding a
`grpc-netty-*` module. Core uses the first provider whose `isSupported()` returns true, and otherwise the first one
that loads, so register only one provider: `java-spiffe-provider` brings in `grpc-netty-linux` at runtime, so exclude
it when you register your own.

## Java SPIFFE Helper

The `java-spiffe-helper` module manages X.509 SVIDs and Bundles in Java Keystores.

### Docker Image

Pull the `java-spiffe-helper` image from `ghcr.io/spiffe/java-spiffe-helper:0.10.1`.

For more details, see [java-spiffe-helper/README.md](java-spiffe-helper/README.md).

## JARs that include all dependencies

`java-spiffe-provider` and `java-spiffe-helper` also have a fat JAR, with all dependencies and the native transport of
one platform. Its classifier depends on the module and the platform:

| Platform      | `java-spiffe-provider` | `java-spiffe-helper` |
|---------------|------------------------|----------------------|
| Linux x86_64  | `all-linux-x86_64`     | `linux-x86_64`       |
| macOS x86_64  | `all-osx-x86_64`       | `osx-x86_64`         |
| macOS aarch64 | `all-osx-aarch_64`     | `osx-aarch_64`       |

Maven Central has only the Linux ones. For macOS, clone this repository on a machine of that platform, check out the
release's tag and run `./gradlew assemble`, which writes the JARs to `build/libs/`. It needs JDK 17 or later.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to build and test a change, open a pull request and release.
