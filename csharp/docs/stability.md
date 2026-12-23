# Stability and support

The packages target `net10.0` with nullable annotations. Applications can
consume them on .NET 10 or 11. CI builds with the pinned SDK and also runs
the tests on .NET 11. The public target follows supported .NET LTS releases.
Reassess the minimum when its LTS support ends and announce a change in
the [changelog](../CHANGELOG.md).

The first public releases will be 0.x. Pin the same version of the libraries
and tool, review the changelog before a minor update and rerun the store
contracts against your implementation. Breaking changes can occur in 0.x
minor releases. The conformance executable and repository scripts are private.

Availability of cryptographic algorithms depends on the platform. Check
ML-DSA support on each deployment host before selecting it. A configuration
that requires an unavailable algorithm fails at construction.
