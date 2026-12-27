# Versions and compatibility

How the Java artifacts version, what counts as a breaking change, and which
Java versions they support. Use it to decide when to upgrade and what to check
when you do.

## Upgrade an existing application

For upgrades from 0.5.0, start with the [shared version ranges and preparation steps](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

1. Replace [code record patterns](../CHANGELOG.md#migrating-authorization-code-record-patterns-from-050) with accessors.
2. Update [device services and subscribers](../upgrades/device-subscriptions.md).
3. Wrap [held values](../upgrades/held-values.md), persist [refresh scope](../upgrades/refresh-scope.md) and recompile every module.

Before deploying, [check mixed versions and rollback](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md#3-switch-workers-and-check-rollback).

## Versioning

The Java artifacts follow [semantic versioning](https://semver.org/) and
ship together on Maven Central. [Import the bill of materials](../README.md#install)
(`com.udibo:udibo-oauth2-bom`) and leave the version off each module it manages.

### Check a Java release

Find the `java/vX.Y.Z` tag for the version you plan to use. In the
[Java changelog](https://github.com/udibo/oauth2/blob/main/java/CHANGELOG.md),
read the entries since your installed version for changes that affect your app.

For example, `java/v0.3.0` was released on December 19, 2026. Check the
[release notes](https://github.com/udibo/oauth2/blob/2764f33182103688ff9d740f6004cf5d3df4fc20/java/CHANGELOG.md)
and [MIT license](https://github.com/udibo/oauth2/blob/2764f33182103688ff9d740f6004cf5d3df4fc20/LICENSE)
at that tag. The [0.3.0 BOM on Maven Central](https://repo.maven.apache.org/maven2/com/udibo/udibo-oauth2-bom/0.3.0/udibo-oauth2-bom-0.3.0.pom)
selects 0.3.0 for both `udibo-oauth2` and `udibo-oauth2-testing`.

If you issue tokens, run the [client credentials check](guides/host-an-authorization-server.md#test-client-credentials-in-java)
with your chosen BOM. The worker should get the read scope and fail to get
the write scope.

### Upgrading encrypted session cookies

If your BFF uses encrypted session cookies and you are
upgrading from before 0.2.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### While 0.x

- A **minor** (`0.X.0`) may break the API. Every breaking change is marked
  `feat!:` or `fix!:` in its commit and called out in the changelog with what
  to change.
- A **patch** (`0.x.Y`) keeps the API, subject to the security exception
  below.

Maven and Gradle do not read `0.x` ranges the way Cargo does, so pin an exact
version and upgrade minors on purpose.

### From 1.0

- Breaking changes ship only in majors, batched rather than one at a time.
- Anything removed in a major is first marked `@Deprecated`, with its
  Javadoc naming the replacement, for at least one minor.
- Minors add; patches fix.

## Minimum supported Java version

The artifacts need **Java 21** or later. They are compiled with
`--release 21`, and CI tests every artifact on JDK 21 and JDK 25. For ML-DSA,
use JDK 24 or later or a JDK 21 build that includes ML-DSA. Generating or
importing an ML-DSA key requires a provider that supports the algorithm.

- A raise ships only in a minor (a `0.X.0` before 1.0), never in a patch, and
  the changelog says so.
- It happens only when a dependency or a language feature needs it, not to
  track the newest release.

## Modules and dependencies

- Every artifact is a named JPMS module (`com.udibo.oauth2`,
  `com.udibo.oauth2.identity`, `com.udibo.oauth2.servlet`,
  `com.udibo.oauth2.testing`) and also works on the class path.
- The core depends on jackson-core and `udibo-http-error`; identity adds
  Bouncy Castle for the bcrypt, argon2 and scrypt verifiers. Raising a
  dependency's version within its compatible range is not breaking; adding a
  required dependency to an artifact, or dropping support for a Spring Boot
  or Jakarta Servlet generation, is.
- The library starts no threads and picks no executor. Blocking calls run on
  the caller's thread, so virtual threads suit them; interruption cancels and
  throws `InterruptedException`.

## What is public API

- Every public type and member in an exported package, as Javadoc shows it:
  `com.udibo.oauth2`, `.bff`, `.crypto`, `.http`, `.identity`,
  `.identity.external`, `.servlet`, `.testing` and `.testing.contract`, plus
  the Spring Boot starter's auto-configuration and properties.
  `com.udibo.oauth2.internal` is exported only to the library's own modules
  and is not API.
- The `udibo-oauth2` command and its subcommands and flags: `oidc keygen`,
  `oidc rotate`, `idp dev`.
- **Wire behavior.** Endpoint requests and responses, error codes and
  challenge headers are API: a change that breaks a conforming OAuth 2.0 or
  OpenID Connect client is breaking even when no Java signature moved. The
  shared [`spec/`](../../spec/) and [conformance suite](../../conformance/)
  pin it for every language.
- **Store and hook interfaces** (`ClientService`, `TokenStore`,
  `IdentityUserStore`, `RateLimitStore`, …). Adding an abstract method is
  breaking; adding a `default` method is not. A new contract case that a
  correct store already passes is not breaking; one that changes what a store
  must do is.
- Event types (`IdentityEvent`, `ClientEvent` and the other `...Event`
  sealed interfaces) may gain permitted subtypes in a compatible release, as
  new flows report new things. Give a `switch` over an event a `default`
  branch. Other sealed types, such as outcomes and error codes, change only in
  a breaking release, so a `switch` over them can stay exhaustive.

Not public API: unexported packages, the `conformance`, `docs` and `consumer`
projects, and the examples.

## Security exceptions

A security fix may tighten behavior in a patch, such as stricter validation of
malformed input, when the old behavior was a vulnerability. If a fix must break
a documented API, it ships as the smallest honest semver bump with a clear
changelog notice. A vulnerability is not held back for a major.

## What we promise not to do

- Remove or paywall a shipped capability. MFA and core sign-in stay free.
- Rename types or members without a deprecation window after 1.0.
- Make a default less secure. Defaults only tighten, and a tighter default is
  documented as breaking.

The TypeScript package follows the same policy in its own terms
([TypeScript stability](../../typescript/docs/stability.md)).
