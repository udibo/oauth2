# Recover from partial failures in the identity flows

> **Every language.** This page applies to the TypeScript and Rust
> implementations alike. It names things the TypeScript way: types keep the
> same names in Rust, methods and options use the same words in snake_case
> (`replaceCredential` is `replace_credential`), an option TypeScript takes in
> milliseconds (`maxAgeMs`) takes a `Duration` in Rust, and a contract suite
> `runXContractTests` is the macro `run_x_contract_tests!`.
> [`rust/EXPORTS.md`](../rust/EXPORTS.md) maps every TypeScript export to its
> Rust path. Where the languages differ, the page says so.

The identity flows write to several app-owned stores in sequence: a token or
code store, your user store, your session store, the lockout store and the rate
limiter. A store can fail between two of those writes. This guide lists every
state such a failure can leave behind in password reset, email verification,
passwordless sign-in and MFA recovery codes. For each state it gives the signal
your app receives and the steps that finish or undo the change.

Single-use credentials are spent **before** the change they authorize, with
one exception. Two concurrent submissions of one link or code therefore resolve
to exactly one success, and the loser writes nothing. The cost of that ordering
is that a failure after the spend leaves the credential used up. The user then
asks for a new one. No state below leaves a spent credential usable.

The exception is email verification: `markEmailVerified` runs before the link is
spent. Marking an address verified twice is harmless, while spending the link
first would cost the user a new link whenever the write failed. That is why
`markEmailVerified` must be idempotent.

Subscribe to `onEvent` and alert on the events named here. The flows also log
the best-effort failures, prefixed `[@udibo/oauth2]`: with `console.error` in
TypeScript, and as `tracing` errors in Rust.

## Password reset

`resetPassword` spends the reset link, then calls
`IdentityUserStore.resetCredential`, which writes the new password, clears an
imported hash and revokes the sessions your database holds in one transaction.
It then voids pending sign-in links and codes, revokes sessions through a
configured `sessions` service and clears the failed-attempt lockout. Only the link spend comes
first; the rest run in that order.

| Failing step                             | Already changed                                     | Signal                                                                                | Recovery                                                                                                                                       |
| ---------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Hashing or `resetCredential`             | Link spent                                          | `password_reset.failed` with `credential_write_failed` and `userId`, error rethrown   | None needed. The old password still works and no session was touched. The user requests a fresh link                                          |
| `TokenFlowStore.deleteBySubject`         | Password changed                                    | Logged; the reset succeeds                                                            | Pending sign-in links stay redeemable until they expire (15 minutes by default). Delete them from your token store to close that window      |
| `OtpStore.invalidate`                    | Password changed, links voided                      | Logged; the reset succeeds                                                            | The pending sign-in code stays usable until it expires (10 minutes by default). Invalidate it in your code store                               |
| `RevocableSessionService.revokeAllByUser` | Password changed, passwordless credentials voided   | `password_reset.failed` with `session_revocation_failed` and `userId`, error rethrown | Call `revokeAllByUser(userId)` again until it succeeds. Until then, every session the user had before the reset stays signed in                |
| `AccountLockout.reset`               | Password changed, sessions revoked                  | `password_reset.failed` with `lockout_reset_failed` and `userId`, error rethrown      | Call `reset(userId)` on your lockout, or let the lock lapse. Until then a locked account cannot sign in with the new password                 |

A failed reset never emits `password_reset.completed`, and the error reaches
your route without saying how far the reset got. The new password is already in
effect after `session_revocation_failed` and `lockout_reset_failed`, but not
after `credential_write_failed`. So the message to the user should say that the
password may have changed, and suggest signing in with the new password before
requesting a new link. A locked account may still refuse it until the lock
lapses.

### Make the password write and the revocation one transaction

The `session_revocation_failed` row is the dangerous one: the user reset the
password to lock someone out, and that person's session is still live. When
your users and sessions share a database, have
`IdentityUserStore.resetCredential` revoke the stored sessions in the same
transaction that replaces the credential and drops any imported hash, and
return the number of sessions revoked. A failure inside it rolls everything
back, so it reports `credential_write_failed` with the old password
and sessions intact. `password_reset.completed` carries `sessionsRevoked`, the
number of sessions the reset revoked. In TypeScript:

```ts
import type {
  IdentityUserStore,
  PasswordCredential,
} from "@udibo/oauth2/identity";

interface AppUser {
  id: string;
}
interface Transaction {
  updateCredential(userId: string, credential: PasswordCredential): Promise<void>;
  clearImportedHash(userId: string): Promise<void>;
  revokeSessions(userId: string): Promise<number>;
}
declare const users: IdentityUserStore<AppUser>;
declare function transaction<T>(
  work: (tx: Transaction) => Promise<T>,
): Promise<T>;

const store: IdentityUserStore<AppUser> = {
  ...users,
  resetCredential: (userId, credential) =>
    transaction(async (tx) => {
      await tx.updateCredential(userId, credential);
      await tx.clearImportedHash(userId);
      return await tx.revokeSessions(userId);
    }),
};
```

In Rust, where dropping a transaction without committing it rolls it back:

```rust
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::password::PasswordCredential;
use udibo_oauth2_identity::service::IdentityUserStore;
# use udibo_oauth2_identity::service::ReplaceCredentialBinding;

/// A transaction in your database client.
#[async_trait]
pub trait Transaction: Send {
    async fn update_credential(
        &mut self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError>;
    async fn clear_imported_hash(&mut self, user_id: &str) -> Result<(), IdentityError>;
    async fn revoke_sessions(&mut self, user_id: &str) -> Result<u64, IdentityError>;
    async fn commit(self: Box<Self>) -> Result<(), IdentityError>;
}

#[async_trait]
pub trait Database: Send + Sync {
    async fn begin(&self) -> Result<Box<dyn Transaction>, IdentityError>;
}

pub struct Users {
    db: Box<dyn Database>,
}

#[async_trait]
impl IdentityUserStore for Users {
    type User = String;
    type Profile = ();

    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError> {
        let mut tx = self.db.begin().await?;
        tx.update_credential(user_id, credential).await?;
        tx.clear_imported_hash(user_id).await?;
        let revoked = tx.revoke_sessions(user_id).await?;
        tx.commit().await?;
        Ok(revoked)
    }

    // The other methods, over the same database.
#     async fn create(&self, _: (), _: PasswordCredential) -> Result<String, IdentityError> {
#         unimplemented!()
#     }
#     async fn find_by_identifier(&self, _: &str) -> Result<Option<String>, IdentityError> {
#         unimplemented!()
#     }
#     async fn find_by_email(&self, _: &str) -> Result<Option<String>, IdentityError> {
#         unimplemented!()
#     }
#     async fn email_of(&self, _: &String) -> Result<Option<String>, IdentityError> {
#         unimplemented!()
#     }
#     async fn get_credential(&self, _: &str) -> Result<Option<PasswordCredential>, IdentityError> {
#         unimplemented!()
#     }
#     async fn set_credential(&self, _: &str, _: PasswordCredential) -> Result<(), IdentityError> {
#         unimplemented!()
#     }
#     async fn replace_credential(
#         &self,
#         _: &str,
#         _: Option<&PasswordCredential>,
#         _: PasswordCredential,
#         _: ReplaceCredentialBinding,
#     ) -> Result<bool, IdentityError> {
#         unimplemented!()
#     }
#     async fn mark_email_verified(&self, _: &str, _: Option<&str>) -> Result<(), IdentityError> {
#         unimplemented!()
#     }
}
# fn main() {}
```

In Python, where leaving an `async with` transaction block by an exception
rolls it back:

<!-- prelude
class YourUserStore:
    """Stands in for your store's other methods."""
-->
```python no_run
from contextlib import AbstractAsyncContextManager
from typing import Protocol

from udibo.oauth2.identity import PasswordCredential


class Transaction(Protocol):
    """A transaction in your database client."""

    async def update_credential(self, user_id: str, credential: PasswordCredential) -> None: ...
    async def clear_imported_hash(self, user_id: str) -> None: ...
    async def revoke_sessions(self, user_id: str) -> int: ...


class Database(Protocol):
    def transaction(self) -> AbstractAsyncContextManager[Transaction]: ...


class Users(YourUserStore):
    def __init__(self, db: Database) -> None:
        super().__init__()
        self.db = db

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        async with self.db.transaction() as tx:
            await tx.update_credential(user_id, credential)
            await tx.clear_imported_hash(user_id)
            return await tx.revoke_sessions(user_id)

    # The other methods, over the same database.
```

In Java, where a transaction closed without `commit()` rolls back:

```java
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;

/** A transaction in your database client; closing it without commit() rolls it back. */
interface Transaction extends AutoCloseable {
  void updateCredential(String userId, PasswordCredential credential) throws Exception;

  void clearImportedHash(String userId) throws Exception;

  int revokeSessions(String userId) throws Exception;

  void commit() throws Exception;

  /** Rolls back unless commit() ran. */
  @Override
  void close();
}

interface Database {
  Transaction begin() throws Exception;
}

/** The other methods stay abstract here; implement them over the same database. */
abstract class Users<U extends IdentityUser> implements IdentityUserStore<U> {
  private final Database db;

  Users(Database db) {
    this.db = db;
  }

  @Override
  public int resetCredential(String userId, PasswordCredential credential) throws Exception {
    try (Transaction tx = db.begin()) {
      tx.updateCredential(userId, credential);
      tx.clearImportedHash(userId);
      int revoked = tx.revokeSessions(userId);
      tx.commit();
      return revoked;
    }
  }
}
```

In C#:

```csharp
static async Task<int> ResetCredentialAsync(
    Func<Task> updateCredential,
    Func<Task> clearImportedHash,
    Func<Task<int>> revokeSessions)
{
    using var transaction = new System.Transactions.TransactionScope(
        System.Transactions.TransactionScopeAsyncFlowOption.Enabled);
    await updateCredential();
    await clearImportedHash();
    int revoked = await revokeSessions();
    transaction.Complete();
    return revoked;
}

// Exercise the order with stand-ins for database writes.
var writes = new List<string>();
int count = await ResetCredentialAsync(
    () => { writes.Add("credential"); return Task.CompletedTask; },
    () => { writes.Add("import"); return Task.CompletedTask; },
    () => { writes.Add("sessions"); return Task.FromResult(2); });
if (count != 2 || !writes.SequenceEqual(["credential", "import", "sessions"]))
    throw new InvalidOperationException();
```

In Ruby:

```ruby
# All three models use the same Active Record connection.
class AccountRepository
  def initialize(accounts:, credentials:, sessions:)
    @accounts = accounts
    @credentials = credentials
    @sessions = sessions
  end

  def reset_credential(user_id, credential)
    @accounts.transaction do
      account = @accounts.lock.find(user_id)
      @credentials.find_by!(user_id: account.id).update!(
        salt: credential.salt, iterations: credential.iterations,
        password_digest: credential.digest.expose, imported_hash: nil
      )
      @sessions.where(user_id: account.id).delete_all
    end
  end
end
```

In C# bind all three operations to the same user in the store's
`ResetCredentialAsync` implementation. Open the database connection inside the
scope and enlist it in the ambient transaction. A failed write must throw before
`Complete`. The sample list checks call order only. Use an explicit database
transaction when the driver cannot enlist.

Let database exceptions leave the transaction block so Active Record
rolls it back. A successful block returns the number of sessions deleted.
Filter credential columns from query logs.

The PHP store owns the transaction. Install the identity-users and
identity-sessions schemas on the same database. Call this operation only
after verifying the reset proof.

In PHP:

```php
<?php
use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Identity\PasswordCredential;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\PdoIdentityUserStore;

$commitReset = static function (
    PDO $connection,
    ClockInterface $clock,
    #[SensitiveParameter] Secret $storageKey,
    string $userId,
    #[SensitiveParameter] PasswordCredential $replacement,
): int {
    $users = new PdoIdentityUserStore($connection, $clock, $storageKey);
    return $users->resetCredential($userId, $replacement);
};
```

Session state that lives outside that database, such as a cache of accepted
session ids, is outside the transaction. If you also configure a `sessions`
service, `resetPassword` calls its `revokeAllByUser` after the transaction
commits, so that state is revoked too. The sessions already revoked in the
database are not revoked again, and a failure there reports
`session_revocation_failed` with the password changed and the stored sessions
already revoked. Leave `sessions` unset only when the transaction covers every
place a session lives. Verify the implementation with
`runIdentityUserStoreContractTests` ([Integration testing](../typescript/docs/guides/testing.md) (TypeScript; [Rust](../rust/docs/guides/testing.md))).

## Email verification

`verifyEmail` marks the address verified **before** it spends the link, so the
link stays usable whenever the flag did not change. `markEmailVerified` must be
idempotent for this to be safe. Neither step runs when the request is not signed
in as the link's account: the result is `sign-in-required` or `wrong-account`
and the link stays usable.

| Failing step                    | Already changed                    | Signal                                                         | Recovery                                                                                                                                   |
| ------------------------------- | ---------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `markEmailVerified`             | Nothing                            | Error rethrown                                                 | The user opens the same link again                                                                                                         |
| Spending the link               | Address verified                   | Error rethrown; no `email_verification.completed`              | The user opens the same link again, which verifies idempotently and spends it. Left alone, the link expires. Until then it can verify only the address it was issued for, provided the token carries that email and your `markEmailVerified` filters on it |
| Spending the link loses a race  | Address verified                   | Result `invalid` for this caller, `completed` for the winner   | None needed                                                                                                                                |

## Passwordless sign-in

The request half never surfaces a store or mailer failure, so that an outage is
not an account-enumeration oracle. The events are the only signal.

| Failing step                                   | Already changed                         | Signal                                     | Recovery                                                                                         |
| ---------------------------------------------- | --------------------------------------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| Minting a link or code                         | Nothing                                 | `credential_mint.failed`                   | The user requests again once the store is back                                                   |
| Delivery, then invalidating the minted credential | Nothing usable                       | `delivery.failed` with `invalidated: true` | The user requests again once the mailer is back                                                  |
| Delivery, and invalidation also fails          | A link or code nobody received is live  | `delivery.failed` with `invalidated: false` | Invalidate it in your token or code store, or let it expire. Nobody holds it, so this is a window, not a leak |
| Throttle reset after a verified code           | Code spent                              | Logged; the result is still `success`      | None needed. The throttle window stays filled until it lapses                                    |
| Your session start after `success`             | Link or code spent                      | Your own error handling                    | The user requests a fresh link or code. The flow cannot replay a spent one                       |

## MFA recovery codes

`MfaService.verify` reads the user's remaining recovery codes before it burns
the submitted one. A read failure therefore fails the attempt with the code
still unspent, and the reported `remainingRecoveryCodes` comes from that read.

| Failing step                              | Already changed                    | Signal                    | Recovery                                                                                                   |
| ----------------------------------------- | ---------------------------------- | ------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Reading the remaining codes               | Nothing                            | Error rethrown            | The user submits the same code again                                                                       |
| `consumeRecoveryHash`                     | Nothing, if the store is atomic    | Error rethrown            | The user submits the same code again                                                                       |
| Throttle reset after a burned code        | Code spent                         | Logged; verification succeeds | None needed                                                                                            |
| `setRecoveryHashes` in `regenerateRecoveryCodes` | Nothing; the old codes still work | Error rethrown        | The user regenerates again. A store must replace the set in one write for this to hold                    |
| Recovery codes stored after enrollment activates | Activation rolled back       | Error rethrown            | The user enrolls again. If the rollback also fails, MFA stays active without recovery codes: have the user regenerate them |
| `clearTotp` in `disable`, after the codes were cleared | Recovery codes removed     | Error rethrown            | MFA stays on with TOTP only. Call `disable` again                                                          |
