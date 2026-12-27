# Versions and compatibility

How the Python package versions, what counts as a breaking change, and which
Python versions it supports. Use it to decide when to upgrade and what to
check when you do.

## Upgrade an existing application

For upgrades from 0.7.0, start with the [shared version ranges and preparation steps](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

1. Convert [durations](../upgrades/durations.md) to `timedelta`.
2. Wrap [held values](../upgrades/held-values.md) in client and session models.
3. Persist [refresh scope](../upgrades/refresh-scope.md) and test your store.

Before deploying, [check mixed versions and rollback](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md#3-switch-workers-and-check-rollback).

## Versioning

`udibo-oauth2` follows [semantic versioning](https://semver.org/), in
versions PEP 440 also reads. Each release is a `python/vX.Y.Z` tag naming the
version in `pyproject.toml`, and is published to PyPI from CI with trusted
publishing and attestations. Commits follow Conventional Commits, and every
breaking change is marked `feat!:` or `fix!:` and called out in the release
notes with what to change.

### Upgrading encrypted session cookies

If your BFF uses encrypted session cookies and you are
upgrading from before 0.3.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### While 0.x

Pin with a compatible-release specifier, such as `udibo-oauth2~=0.5.0`, which
never pulls in `0.6`.

- A **minor** (`0.X.0`) may break the API.
- A **patch** (`0.x.Y`) keeps the API, subject to the security exception
  below.

### From 1.0

- Breaking changes ship only in majors, batched rather than one at a time.
- Anything removed in a major first emits a `DeprecationWarning`, naming its
  replacement, for at least one minor.
- Minors add; patches fix.

## Supported Python versions

The package supports **Python 3.11** and later (`requires-python` in
`pyproject.toml`), and CI tests every supported version on Linux and the newest on
macOS and Windows. A version is dropped only in a minor (a `0.X.0` before 1.0), never in
a patch, and not before CPython itself ends its support.

## Extras

The core needs no web framework. Extras add optional integrations:
`fastapi`, `django`, `flask`, `identity` (Argon2 password hashing) and
`testing` (pytest and pytest-asyncio for the contract suites). Adding an extra
is compatible; removing or renaming one, or making a feature need an extra it
did not need, is breaking.

## What is public API

- Every name a public module lists in `__all__`: `udibo.oauth2` and its
  submodules whose names do not start with `_`. Modules and names starting
  with `_` are not API. The package ships `py.typed`, and its type
  signatures are API: a change that makes correct code fail `pyright
  --strict` or `mypy --strict` is breaking.
- Keyword-only options keep their names; a new option always has a default.
- The `udibo-oauth2` command and its subcommands and flags: `oidc keygen`,
  `oidc rotate`, `idp dev`.
- **Wire behavior.** Endpoint requests and responses, error codes and
  challenge headers are API: a change that breaks a conforming OAuth 2.0 or
  OpenID Connect client is breaking even when no Python signature moved. The
  shared [`spec/`](../../spec/) and [conformance suite](../../conformance/)
  pin it for every language.
- **Service and hook Protocols** (`ClientService`, `TokenStore`,
  `IdentityUserStore`, `RateLimitStore`, ...). Adding a required method is
  breaking. A new contract case that a correct store already passes is not
  breaking; one that changes what a store must do is.
- Result and event types may gain fields with defaults, and StrEnums may gain
  members, in a compatible release. Handle an unknown member.

Not public API: private modules, test helpers' internals, the conformance
harnesses, and the examples.

## Security exceptions

A security fix may tighten behavior in a patch, such as stricter validation of
malformed input, when the old behavior was a vulnerability. If a fix must break
a documented API, it ships as the smallest honest semver bump with a clear
changelog notice. A vulnerability is not held back for a major.

## What we promise not to do

- Remove or paywall a shipped capability. MFA and core sign-in stay free.
- Rename names without a deprecation window after 1.0.
- Make a default less secure. Defaults only tighten, and a tighter default is
  documented as breaking.

The TypeScript package follows the same policy in its own terms
([TypeScript stability](../../typescript/docs/stability.md)).
