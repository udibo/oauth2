# Stability and upgrades

Before 1.0, minor releases may introduce
breaking changes. Review [the changelog](../CHANGELOG.md) and
[port decisions](../PORTING.md) before updating. Install matching
framework and core releases. Keep your application lock file under
version control.

## Upgrade an existing application

For upgrades from 0.3.0, start with the [shared version ranges and preparation steps](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

1. Remove the internal [client cache argument](../upgrades/client-cache.md).
2. Check [wrapped profile identifiers](../upgrades/held-secrets.md).
3. Drain old PDO workers before writing a separate [refresh scope](../upgrades/refresh-scope.md).
4. Remove the [password verifier concurrency argument](../upgrades/password-verifier-limit.md).

Before deploying, [check mixed versions and rollback](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md#3-switch-workers-and-check-rollback).

## Compatibility

Treat documented classes, interfaces and methods as the consumer API.
Internal symbols, conformance harnesses and development command fixtures
can change independently. The [export inventory](../EXPORTS.md) maps
TypeScript names to PHP entry points.

Before upgrading storage, back up persistent state, test schema changes
and exercise token refresh and one-time credential consumption across
workers. Retain decryption and public verification keys until the records
and tokens that use them expire. Rehearse rollback with a test database.

When upgrading to 0.3.0, update all token endpoint workers before
enabling new authorization request features. If the same workers handle
both endpoints, drain the older pool before routing traffic to the new one.

When upgrading from 0.1.0, drain the old workers before switching
to the new version. Ask anyone with a pending email sign-in code
to request a new code after the switch.
