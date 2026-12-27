# Stability and compatibility

The Ruby gems are 0.x releases. Their public APIs may change before 1.0.
Keep the core, identity, Rails and testing packages on the same version.
Check the [changelog](../CHANGELOG.md) and [export map](../EXPORTS.md)
before upgrading. Pending entries are outside the verified Ruby surface.

## Upgrade an existing application

For upgrades from 0.5.0, start with the [shared version ranges and preparation steps](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

1. Rename [duration keywords](../upgrades/seconds.md) and check [listeners and fixtures](../upgrades/listeners.md).
2. Review the [pending sign-in limit](../upgrades/pending-requests.md).
3. Wrap [session identifiers](../upgrades/held-secrets.md) and persist [refresh scope](../upgrades/refresh-scope.md).

Before deploying, [check mixed versions and rollback](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md#3-switch-workers-and-check-rollback).

## Compatibility

If you issue tokens to workers, [run the client credentials test](guides/host-an-authorization-server.md#test-a-client-credentials-grant-in-ruby)
before and after updating your bundle. Check that the issuer still
refuses `notes:write` and grants `notes:read`.

The CI matrix covers Ruby 3.4, Ruby 4.0 and a preview of Ruby head. The
core Rack adapter accepts Rack 3 environments without loading Rack.
Applications using the Rails integration supply Action Pack and Railties.
Key algorithm availability depends on the Ruby OpenSSL provider.

Before upgrading, run your service contracts, test old and new signing
keys together and confirm that in-flight callbacks and refreshes complete.
Keep a rollback plan for persistent store changes and credential upgrades.
The [tracking issue](https://github.com/udibo/oauth2/issues/711) records
the release checklist.
