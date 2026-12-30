# Stability and support

The packages target `net10.0` with nullable annotations. Applications can
consume them on .NET 10 or 11. CI builds with the pinned SDK and also runs
the tests on .NET 11. The public target follows supported .NET LTS releases.
Reassess the minimum when its LTS support ends and announce a change in
the [changelog](../CHANGELOG.md).

## Upgrade an existing application

For upgrades from 0.3.0, start with the [shared version ranges and preparation steps](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

1. Pin the packages together and rebuild callers of [session identifier properties](../upgrades/held-secrets.md).
2. Persist [refresh scope](../upgrades/refresh-scope.md) and test your store.
3. Existing `SessionChanged` handlers still work. Use `using var sub = client.Subscribe(handler)` to stop delivery at the end of a scope.
4. Move token and UserInfo addresses to [`Endpoints`](../upgrades/endpoint-options.md).

Before deploying, [check mixed versions and rollback](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md#3-switch-workers-and-check-rollback).

## Compatibility

Pin the same version of the libraries and tool. Before a minor update,
review the changelog and rerun the store contracts against your implementation.
Breaking changes can occur in 0.x minor releases. The conformance executable and repository scripts are private.

Availability of cryptographic algorithms depends on the platform. Check
ML-DSA support on each deployment host before selecting it. A configuration
that requires an unavailable algorithm fails at construction.
