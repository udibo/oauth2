# Versions and compatibility

How the Rust crates version, what counts as a breaking change, and which Rust
versions and targets they support. Use it to decide when to upgrade and what to
check when you do.

## Upgrade an existing application

For upgrades from 0.10.0, start with the [shared version ranges and preparation steps](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

1. Replace [BFF option literals and patterns](../upgrades/bff-options.md).
2. Wrap [session identifiers and TOTP bytes](../upgrades/held-secrets.md).
3. Persist [refresh scope](../upgrades/refresh-scope.md) and test your store.

Before deploying, [check mixed versions and rollback](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md#3-switch-workers-and-check-rollback).

## Versioning

The crates follow [semantic versioning](https://semver.org/) as Cargo applies
it. release-plz cuts each release from Conventional Commits and runs
[cargo-semver-checks](https://github.com/obi1kenobi/cargo-semver-checks)
against the version on crates.io to choose the bump, so a breaking change
cannot ship as a compatible one by mistake. Nobody picks version numbers by
hand.

### Upgrading encrypted session cookies

If your BFF uses encrypted session cookies and you are
upgrading from before 0.6.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### While 0.x

Cargo treats `0.X.0` to `0.(X+1).0` as breaking and `0.x.Y` to `0.x.(Y+1)` as
compatible, so a `0.1` requirement in `Cargo.toml` never pulls in `0.2`.

- A **minor** (`0.X.0`) may break the API. Every breaking change is marked
  `feat!:` or `fix!:` in its commit and called out in the changelog with what
  to change.
- A **patch** (`0.x.Y`) keeps the API, subject to the security exception
  below.

### From 1.0

- Breaking changes ship only in majors, batched rather than one at a time.
- Anything removed in a major is first marked `#[deprecated]`, naming its
  replacement, for at least one minor.
- Minors add; patches fix.

## Minimum supported Rust version

The crates build on **Rust 1.88** and later (`rust-version` in each
`Cargo.toml`), and CI checks every crate on 1.88 with all features. Raising it
is not a semver break by Cargo's rules, but it can stop your build, so:

- A raise ships only in a minor (a `0.X.0` before 1.0), never in a patch, and
  the changelog says so.
- It happens only when a dependency or a language feature needs it, not to
  track the newest release.
- With Cargo's MSRV-aware resolver (`resolver = "3"`, the default for
  edition 2024 projects), a project that sets its own `rust-version` keeps
  resolving to crate versions that support it.

## Features and targets

- Cargo features are additive. Adding a feature is compatible; removing or
  renaming one, or moving an item behind a feature it did not need, is
  breaking.
- `aws-lc-rs` is the default crypto backend and `fips` selects its FIPS
  module. `rust-crypto` is for `wasm32-unknown-unknown` and other targets
  aws-lc-rs cannot build for; it verifies RSA signatures but cannot sign with
  RSA. With both enabled, aws-lc-rs is used.
- The `resource` and `client` features build for `wasm32-unknown-unknown`
  with `rust-crypto`, and CI checks it. Dropping a target CI builds is
  breaking.
- The crates pick no async runtime. `udibo-oauth2-axum` is the one HTTP
  adapter and uses Tokio.

## What is public API

- Every public item of the published crates (`udibo-oauth2`,
  `udibo-oauth2-axum`, `udibo-oauth2-identity`, `udibo-oauth2-testing`) that
  rustdoc shows, under the features that enable it. Items marked
  `#[doc(hidden)]` are not.
- The `udibo-oauth2` command (`udibo-oauth2-cli`) and its subcommands and
  flags: `oidc keygen`, `oidc rotate`, `idp dev`.
- **Wire behavior.** Endpoint requests and responses, error codes and
  challenge headers are API: a change that breaks a conforming OAuth 2.0 or
  OpenID Connect client is breaking even when no Rust signature moved. The
  shared [`spec/`](../../spec/) and [conformance suite](../../conformance/)
  pin it for every language.
- **Store and hook traits** (`ClientService`, `TokenStore`,
  `IdentityUserStore`, `RateLimitStore`, …). Adding a required method is
  breaking; adding one with a default body is not. A new contract case that a
  correct store already passes is not breaking; one that changes what a store
  must do is.
- Enums and structs marked `#[non_exhaustive]`, most error and event types
  among them, may gain variants or fields in a compatible release. Match
  them with a wildcard arm.

Not public API: private modules, test helpers' internals, the
`udibo-oauth2-conformance` and `udibo-oauth2-docs` crates, and the examples.

## Security exceptions

A security fix may tighten behavior in a patch, such as stricter validation of
malformed input, when the old behavior was a vulnerability. If a fix must break
a documented API, it ships as the smallest honest semver bump with a clear
changelog notice. A vulnerability is not held back for a major.

## What we promise not to do

- Remove or paywall a shipped capability. MFA and core sign-in stay free.
- Rename items without a deprecation window after 1.0.
- Make a default less secure. Defaults only tighten, and a tighter default is
  documented as breaking.

The TypeScript package follows the same policy in its own terms
([TypeScript stability](../../typescript/docs/stability.md)).
