# Versions and compatibility

How the Go module is versioned, which Go versions it supports, and what counts as a breaking change.

## Upgrade an existing application

For upgrades from 0.23.0, start with the [shared version ranges and preparation steps](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

1. Run the [identity rewrite](../upgrades/identity-names.md) against the old module. Name the fields in `PasswordParams` literals. Use [named code fields](guides/host-an-authorization-server.md#migrating-positional-code-literals).
2. Set the [device lifetime](../upgrades/device-lifetime.md) and check [store refusals](../upgrades/store-refusals.md).
3. Convert [browser timestamps](../upgrades/browser-times.md), wrap [held values](../upgrades/held-values.md) and persist [refresh scope](../upgrades/refresh-scope.md).

Before deploying, [check mixed versions and rollback](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md#3-switch-workers-and-check-rollback).

## Releases

Releases are tagged `go/vX.Y.Z` from `main` automatically. Each merged change that alters the module gets one, with the version picked from its Conventional Commit. Changes that touch only tests, CI or docs outside the module produce no release. Each tag's GitHub release lists what changed.

### Upgrading encrypted session cookies

If your BFF uses encrypted session cookies and you are
upgrading from before v0.19.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### While 0.x

- A **minor** release (`v0.X.0`) may break the API. A breaking change is marked `feat!:` or `fix!:` in its commit and appears under "Breaking changes" in the release notes.
- New features also ship as minor releases. Fixes ship as patches (`v0.x.Y`) and keep the API.
- A version that must not be used is retracted in `go.mod`, so `go get` skips it.

### From 1.0

Breaking changes ship only in major versions, which in Go means a new module path (`.../go/v2`). Anything removed is first marked `// Deprecated:` with its replacement.

## What counts as breaking

Removing or renaming an exported identifier. Changing a signature or a struct field's type. Adding a method to an interface you implement. Changing a default in a way that refuses what was accepted before. Changing an answer on the wire that the shared conformance suite checks.

Not breaking: new exported identifiers, new optional struct fields, new optional interfaces (such as `oauth2.Usernamer`), and refusing input the specifications already forbid.

A security fix may refuse input that used to work, even in a patch release, when accepting it was the vulnerability. The release notes say so.

## Go versions

Go 1.26 or later. CI tests the oldest supported release (`1.26.x`) and the latest stable release. The minimum moves only in a minor release, and never past a Go release the Go team still supports.

ML-DSA signing keys need Go 1.27 or later. Under Go 1.26 the module builds without them, and an ML-DSA key is refused at construction.

## Dependencies

The module depends on `go-jose` for JOSE, `fxamacker/cbor` and `go-webauthn` for passkeys, `golang.org/x/crypto` and `go-crypt` for imported password hashes, and `udibo/http-error` for error responses. The SQL stores use `database/sql` with any driver you register; the module's own tests use `mattn/go-sqlite3`. Dependency updates that change behavior are noted in the release.
