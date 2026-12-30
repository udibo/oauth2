# Upgrade an existing OAuth2 application

Use these steps in order for the 0.x versions below. If you start earlier,
check your language's stability guide and changelog for intervening changes.
Keep the previous lockfile and a test copy of the data. Run the application
and its store contracts once before making changes. If you store
passwords, [check saved records](#applications-that-store-passwords)
before changing readers.

## 1. Prepare clients and issuers

- [Authorization codes](authorization-code.md). Move clients to S256 first.
  Keep state, challenge and nonce fields in custom stores. Restart pending
  Discord sign-ins when moving to the connector that checks the callback
  issuer and uses PKCE. Let existing authorization codes expire before
  switching servers.
- [Signed subjects in token exchange](signed-subjects.md). Have the issuer
  supply an expiry before updating consumers. Handle refused subject and
  actor tokens as `invalid_request`. During rollout, older servers can still
  return `invalid_grant`. Resource and audience failures use `invalid_target`.
- Check discovery consumers against missing optional arrays. Only
  `response_types_supported` remains present when empty.

## 2. Migrate the application and stores

Follow the steps for your language. Run rewrites that need old types
**before** changing dependencies. Use the target version's source tree
for tools outside the published package. Upgrade the packages you use
together, then rebuild callers and custom implementations.

### TypeScript

0.133.0 → 0.139.0

1. [Numeric units](../../typescript/upgrades/numeric-units.md), [passkey dependency](../../typescript/upgrades/passkey-dependency.md).
2. [Express types](../../typescript/upgrades/express-types.md), [key refresh](../../typescript/upgrades/reader-refresh.md), [release guide](../../typescript/docs/upgrade-to-1.0.md).
3. [Held secrets](../../typescript/upgrades/held-secrets.md), [refresh scope](../../typescript/upgrades/refresh-scope.md).
4. [Callback issuer and token type](../../typescript/upgrades/client-response-checks.md), [server error text](../../typescript/upgrades/server-error-text.md), [empty scope](../../typescript/upgrades/empty-scope.md), [encrypted cookie storage](../../typescript/upgrades/encrypted-cookie-storage.md).

### Rust

0.10.0 → 0.15.0

1. [BFF options](../../rust/upgrades/bff-options.md).
2. Update struct patterns and run `cargo test`.
3. [Held secrets](../../rust/upgrades/held-secrets.md), [refresh scope](../../rust/upgrades/refresh-scope.md).
4. [Callback issuer and token type](../../rust/upgrades/client-response-checks.md), [device link](../../rust/upgrades/device-link.md), [server error text](../../rust/upgrades/server-error-text.md), [empty scope](../../rust/upgrades/empty-scope.md).

### Go

0.23.0 → 0.31.0

1. [Identity names, parameter fields and test helpers](../../go/upgrades/identity-names.md), [named code fields](../../go/docs/guides/host-an-authorization-server.md#migrating-positional-code-literals).
2. [Device lifetime](../../go/upgrades/device-lifetime.md), [store errors](../../go/upgrades/store-refusals.md).
3. [Browser times](../../go/upgrades/browser-times.md), [held values](../../go/upgrades/held-values.md), [refresh scope](../../go/upgrades/refresh-scope.md).
4. [Empty scope](../../go/upgrades/empty-scope.md).

### Python

0.7.0 → 0.13.0

1. [Durations](../../python/upgrades/durations.md).
2. Check polling and transport adapters.
3. [Held values](../../python/upgrades/held-values.md), [refresh scope](../../python/upgrades/refresh-scope.md).
4. [Callback issuer and token type](../../python/upgrades/client-response-checks.md), [server error text](../../python/upgrades/server-error-text.md), [empty scope](../../python/upgrades/empty-scope.md).

### Java

0.5.0 → 0.13.0

1. [Code record patterns](../../java/CHANGELOG.md#migrating-authorization-code-record-patterns-from-050).
2. [Device lifetime and subscriptions](../../java/upgrades/device-subscriptions.md).
3. [Held values](../../java/upgrades/held-values.md), [refresh scope](../../java/upgrades/refresh-scope.md).
4. [Server error text](../../java/upgrades/server-error-text.md), [empty scope](../../java/upgrades/empty-scope.md).

### C# and .NET

0.3.0 → 0.8.0

1. Pin matching NuGet versions.
2. Rebuild every caller of the changed session properties.
3. [Held secrets](../../csharp/upgrades/held-secrets.md), [refresh scope](../../csharp/upgrades/refresh-scope.md).
4. [Endpoint options](../../csharp/upgrades/endpoint-options.md), [empty scope](../../csharp/upgrades/empty-scope.md).

### PHP

0.3.0 → 0.10.0

1. Check long-running workers.
2. [Client cache](../../php/upgrades/client-cache.md).
3. [Held secrets](../../php/upgrades/held-secrets.md), [refresh scope and PDO deployment](../../php/upgrades/refresh-scope.md).
4. [Password verifier limit](../../php/upgrades/password-verifier-limit.md), [empty scope](../../php/upgrades/empty-scope.md).

### Ruby

0.5.0 → 0.12.0

1. [Seconds](../../ruby/upgrades/seconds.md).
2. [Listeners and fixtures](../../ruby/upgrades/listeners.md), [pending requests](../../ruby/upgrades/pending-requests.md).
3. [Held secrets](../../ruby/upgrades/held-secrets.md), [refresh scope](../../ruby/upgrades/refresh-scope.md).
4. [Device link](../../ruby/upgrades/device-link.md), [empty scope](../../ruby/upgrades/empty-scope.md).

### Applications that store passwords

Check the largest PBKDF2 iteration count in your native records. Include
100,000 for rows without parameters. You can keep the current write format.

- The standalone PBKDF2 reader defaults to a limit of 10,000,000 iterations.
  Check your language's guide for overrides.
- A mixed reader uses its configured PBKDF2 count as a **fixed limit**.
  It defaults to 600,000 and cannot exceed 10,000,000. A higher stored
  count prevents sign-in. Set the limit high enough for every saved row
  and keep it through rollback. If a row exceeds the maximum, resolve
  that account before enabling mixed reads.
- Preserve absent settings on older PBKDF2 rows. In particular, Python's
  `dataclasses.asdict` can now add `settings: None`. If an old reader
  passes the mapping as keyword arguments, omit that unset key while it
  remains in service. Keep populated settings intact.
- When recompiling Java record patterns, match all three components of
  `PasswordHashParams` or use accessors. The two-argument constructor
  still works.
- Check the runtime and library requirements before deploying a mixed
  reader, even when you keep the old writer. See
  [TypeScript](../../typescript/docs/guides/add-login.md#password-hashing),
  [Rust](../../rust/docs/guides/migrate-passwords.md#moving-between-native-password-formats),
  [Go](../../go/docs/guides/migrate-passwords.md#moving-between-native-password-formats),
  [Python](../../python/docs/guides/migrate-passwords.md#moving-between-native-password-formats),
  [Java](../../java/docs/guides/migrate-passwords.md#moving-between-native-password-formats),
  [C#](../../csharp/docs/guides/migrate-passwords.md#moving-between-native-password-formats),
  [PHP](../../php/docs/guides/migrate-passwords.md#moving-between-native-password-formats)
  and [Ruby](../../ruby/docs/guides/migrate-passwords.md#moving-between-native-password-formats).
- Test a saved account with each build. Deploy readers for both formats
  everywhere, including the rollback build, before allowing a new format
  on sign-in. Store and compare the complete parameters in the same
  conditional update. Returning to the old write format leaves existing
  rows in the new format.

## 3. Switch workers and check rollback

1. Deploy readers that understand both record shapes before writing the
   separate refresh scope. On an old record without it, use the access
   scope. Persist both scopes in the same rotation. Old readers see only
   the access scope. An old writer can discard the wider grant. If that happens,
   request fresh authorization to recover it. Drain workers that cannot
   preserve both fields. **Drain old PHP PDO workers before the
   first such write** because they reject the new shape.
2. Keep the same cookie keys and names. Test an old session and a pending
   callback with the new version, then test the reverse with a second copy.
   Check a narrowed access token and introspect both tokens. Refresh again
   without a scope and verify the original grant subject to current policy.
   Revoke and reauthorize for a permanent reduction.
3. Test sign-in, refresh and logout through the application. Verify the
   protected route refuses the signed-out session. If you roll back, stop
   new writers first. Keep compatible readers or require fresh sign-in for
   affected records. Never restore spent codes or revoked tokens from a
   snapshot.
