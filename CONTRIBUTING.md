# Contributing to java-spiffe

Report a vulnerability [privately](SECURITY.md), not in an issue or a pull request.

## Set up

You need Linux or macOS, Git, and JDK 17, 21 or 25, the versions CI builds with. Gradle doesn't run on anything older
than 17.

If you can't push to this repository, fork it and clone your fork instead.

```sh
git clone https://github.com/spiffe/java-spiffe.git
cd java-spiffe
./gradlew build
```

## Test a change

While you work, run the tests of one module or one class:

```sh
./gradlew :java-spiffe-core:test
./gradlew :java-spiffe-core:test --tests 'io.spiffe.spiffeid.SpiffeIdTest'
```

Before you open a pull request, run the whole build. It doesn't need a SPIRE agent:

```sh
./gradlew build
```

It includes:

- all the JARs, which it also copies to `build/libs/` (`./gradlew assemble` does only this)
- the unit tests, and the Workload API client tests that use a real Netty transport
- the [binary compatibility check](#binary-compatibility) and its tests
- a check that the macOS transport modules use a single Netty version

It doesn't compile the integration tests. If you change them, run `./gradlew integrationTestClasses`, which works
without SPIRE.

On your pull request, CI runs the build on Linux and macOS with each JDK, the integration tests on Linux, and the
`java-spiffe-helper` image against SPIRE in a Kubernetes cluster.

## Integration tests

The integration tests need a SPIRE server and agent, which `.github/workflows/scripts/integration-tests.sh` sets up on
Linux, on x86_64 or arm64. On other platforms, rely on your pull request's CI, which runs these tests.

The script is written for CI. Run it in a disposable virtual machine or container, because it:

- downloads SPIRE from GitHub and unpacks it into `spire-1.16.0/` in the current directory
- runs a SPIRE server and agent, with their sockets and logs in `/tmp/spire-server` and `/tmp/spire-agent`
- when it ends, even after a failure, kills every `spire-server` and `spire-agent` process with SIGKILL, not only its
  own, and deletes the API sockets in those two folders and `spire-1.16.0/`

`--yes` accepts this. Without it, the script changes nothing and exits. Besides the JDK, it needs `curl`, `tar` and
`killall`. Run it from the repository root:

```sh
.github/workflows/scripts/integration-tests.sh --yes
```

Arguments after `--yes` go to Gradle, for example `--yes --info`.

The logs stay in `/tmp/spire-server/server.log` and `/tmp/spire-agent/agent.log`. If the script fails before it starts
the tests, `spire-1.16.0/` can stay too: delete it.

## Binary compatibility

`./gradlew check`, which `build` includes, runs japicmp on `java-spiffe-core` and `java-spiffe-provider`. It compares
each module's regular JAR with its latest stable release on Maven Central, a version of the form `major.minor.patch`.
The helper, native transport, test-fixture and fat JARs aren't compared. Each side's dependencies are resolved
separately and only used to look up referenced types: their own API changes aren't reported.

The check covers public and protected APIs, including synthetic bridge methods, and leaves out the `internal` and
generated `grpc` packages, as the Javadoc does. A binary-incompatible change fails the build. A compatible addition or
a change that only breaks source compatibility doesn't.

`GrpcChannelProvider` and `ManagedChannelWrapper` are supported extension points in an `internal` package, so a second
task that runs with `japicmp`, `japicmpExtensionPoints`, compares them. It also fails on source incompatibilities, such
as a new abstract method in `GrpcChannelProvider`.

To run only these checks:

```sh
./gradlew :java-spiffe-core:japicmp :java-spiffe-provider:japicmp
```

The text and HTML reports are in `<module>/build/reports/japicmp/`, also when the check fails.

### Choose the baseline

On a maintenance branch, compare with the release the branch was developed from:

```sh
./gradlew check -PbaselineVersion=0.8.17
```

Without `baselineVersion`, every run asks Maven Central for the latest release. Gradle reuses a passing comparison until
either JAR, its dependencies or the configuration of the check changes. To work offline, pin the baseline and add
`--offline`, once the artifacts are cached. A baseline that can't be resolved fails the build.

`-PbaselineVersion=none` skips the comparison with a warning. It's only for a first release, when no baseline exists,
not for accepting a breaking change.

### Accept a breaking change

Add the narrowest possible exclusion to the `japicmp` task in the affected module's `build.gradle`, with a comment that
gives the reason, and a **Breaking changes** entry in `CHANGELOG.md` that says whether consumers need to recompile or
migrate. Deprecating an API first doesn't make its removal compatible. For example:

```groovy
tasks.named('japicmp') {
    methodExcludes.add('io.spiffe.example.Example#method(java.lang.String)')
}
```

- Use `fieldExcludes` for a field, and `classExcludes` only to remove a whole type. Don't exclude packages or turn off
  the failure.
- A method exclusion has parameter types but no return type, so it also hides later changes to that method. Remove it
  once the baseline contains the change.
- For the two extension points, add the exclusion to `japicmpExtensionPoints`.

### Test the check

If you change `gradle/binary-compatibility.gradle`, run its tests:

```sh
./gradlew binaryCompatibilityTest
```

They compare small APIs in temporary local Maven repositories. One test downloads the 0.8.14 and 0.8.15 core JARs from
Maven Central.

## Pull requests

- Sign off every commit with `git commit -s`. The DCO check requires it.
- Write commit messages and the pull request title as
  [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), for example
  `fix(helper): replace complete trust bundle sets safely`. The scope is optional.
- Add or update tests when behavior changes, and update the documentation it affects.
- If a consumer can observe the change after upgrading, add an entry under `[Unreleased]` at the top of `CHANGELOG.md`.
  Create that section if it isn't there.
- Fill in the pull request template.

One of the maintainers in [CODEOWNERS](CODEOWNERS) has to approve the pull request.

## Releases

This part is for maintainers. Before you tag, commit the new `version` in `gradle.properties`, the versions in the
READMEs, and the version and date in place of `[Unreleased]` in `CHANGELOG.md`. The published artifacts take their
version from `gradle.properties`, and the image takes its tag from the Git tag.

Pushing a tag of the form `vX.Y.Z` starts the [release workflow](.github/workflows/release_build.yml), which:

1. signs the artifacts of every module and uploads them to Maven Central. The upload isn't public until you publish the
   deployment in the [Central Portal](https://central.sonatype.com/publishing/deployments).
2. builds the `java-spiffe-helper` image for `linux/amd64` and `linux/arm64` and pushes it to
   `ghcr.io/spiffe/java-spiffe-helper:X.Y.Z`. This step runs after the upload and doesn't wait for you to publish the
   deployment.

The workflow runs on Linux x86_64, so the release has [fat JARs](README.md#jars-that-include-all-dependencies) only for
that platform.
