---
applyTo: "**/build.gradle,**/settings.gradle,**/gradle.properties,**/module-info.java"
---

This is a multi-module Gradle build (`java-spiffe-core`, its `grpc-netty-*` transport modules, `java-spiffe-provider`, `java-spiffe-helper`, `java-spiffe-bom`) published to Maven Central, targeting Java 8 source/target compatibility.

Check:
- dependency version bumps for known CVEs, license changes, and transitive impact across modules
- `nettyVersion` in the root `build.gradle`, which must match the Netty version that `grpc-netty` uses; `verifyNettyVersions` fails the build when a gRPC bump leaves them apart
- new dependencies added to a module that should stay dependency-light (especially `java-spiffe-core`)
- changes that would raise the minimum Java version, since the project targets Java 8
- `module-info.java` changes for exported/required packages that would change the public module surface
- publishing configuration (`com.vanniktech.maven.publish`, signing, artifact coordinates) for accidental changes to what gets published or how it is versioned

Flag any dependency or build change without a stated reason, and any change that could silently alter what is published to Maven Central.
