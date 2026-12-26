# Stability and upgrades

Before 1.0, minor releases may introduce
breaking changes. Review [the changelog](../CHANGELOG.md) and
[port decisions](../PORTING.md) before updating. Install matching
framework and core releases. Keep your application lock file under
version control.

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
