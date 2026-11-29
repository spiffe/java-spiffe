# Security Policy

## Supported Versions

Security fixes are released on top of the latest
[java-spiffe release](https://github.com/spiffe/java-spiffe/releases) and are
not backported to earlier releases, so please stay on the latest release.
Reports about any released version are welcome.

## Reporting a Vulnerability

Use GitHub to [report a vulnerability privately](https://github.com/spiffe/java-spiffe/security/advisories/new),
or email <security@spiffe.io> if you cannot use GitHub. Please keep
vulnerability details out of public issues, pull requests, and discussions.

A short description and the potential impact are enough to start. If available,
include the affected Maven artifact (such as `io.spiffe:java-spiffe-provider`),
its version, your JDK version, and any relevant configuration or steps to
reproduce. Remove credentials, private keys, and tokens before sharing.

Maintainers will follow up through the private report or by email to assess
the issue and coordinate disclosure. Please keep the report private until a fix or mitigation
is available, unless otherwise agreed. Published disclosures are listed in the
[repository's security advisories](https://github.com/spiffe/java-spiffe/security/advisories).
