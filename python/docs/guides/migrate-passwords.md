# Migrate passwords

Moving users from another system usually means moving password hashes you
cannot reverse. Forcing everyone to reset their password loses users, so the
identity service signs them in with their old hash instead and quietly
replaces it with its own on the way. Nobody notices the move.

This builds on [Add login over your database](add-login.md). Everything here
is in `udibo.oauth2.identity.migration`.

## The model: upgrade on sign-in

1. Import each user with their old hash in a separate column (the "legacy
   credential") and no native credential.
2. At sign-in, a user with no native credential has their password checked
   against the legacy hash by the verifier for its format.
3. On a match, the service hashes the password the native way and stores it
   with a compare-and-set that still requires the verified legacy hash, then
   clears the legacy hash. From then on the user is like any other.

A user who never signs in again keeps the legacy hash. After a cutoff you can
send the remaining ones a password-reset link and drop the column.

## Which formats are built in

| Format | Verifier | Needs |
| --- | --- | --- |
| PBKDF2 (Django `pbkdf2_sha256$`, PHC `$pbkdf2-sha256$i=`, passlib `$pbkdf2-sha256$`, and SHA-1/SHA-512 variants) | `Pbkdf2Verifier` | nothing |
| scrypt (`$scrypt$`) | `ScryptVerifier` | nothing (`hashlib.scrypt`) |
| argon2 (`$argon2id$`, `$argon2i$`, `$argon2d$`) | `Argon2Verifier` | the `identity` extra (`argon2-cffi`) |
| bcrypt, or anything else | your `LegacyPasswordVerifier` | |

The built-in verifiers refuse hashes whose cost is beyond a ceiling
(`max_memory_kib`, `max_iterations`, `max_memory_bytes` and friends), so a
planted hash cannot make one sign-in burn seconds of CPU or gigabytes of
memory. Checks run in a worker thread, off the event loop. The scrypt and
argon2 verifiers run at most four checks at once (`max_concurrent`); one past
the limit raises `PasswordNotCheckedError` and does not count as a failed
attempt.

## Wire it up

Two store methods read and clear the legacy column:
`get_legacy_credential` and `clear_legacy_credential`. `replace_credential`
must also honor its `ReplaceCredentialBinding`: when
`binding.legacy_credential` is set, write only if the legacy column still
holds exactly that value, in the same statement; the service calls
`clear_legacy_credential` after it. In SQL, clearing it in the same
statement as well:

```sql
UPDATE users SET credential = $3, legacy_credential = NULL
WHERE id = $1 AND credential IS NOT DISTINCT FROM $2
  AND legacy_credential IS NOT DISTINCT FROM $4
```

The `Users` store in [Add login](add-login.md#implement-identityuserstore-over-your-database)
already does both. Then list the verifiers for the formats in your export:

Install `pip install "udibo-oauth2[identity]"`. Copy the first block of [Add login](add-login.md) into `migrate.py` and append this test.

<!-- prelude
import secrets
from collections.abc import Mapping
from dataclasses import dataclass

from udibo.oauth2.identity import (
    IdentityError,
    IdentityErrorCode,
    PasswordCredential,
    ReplaceCredentialBinding,
)


@dataclass(frozen=True)
class AppUser:
    id: str
    email: str


@dataclass
class Row:
    user: AppUser
    credential: PasswordCredential | None
    legacy_hash: str | None = None
    email_verified: bool = False


def normalize(email: str) -> str:
    return email.strip().lower()


class Users:
    def __init__(self) -> None:
        self.rows: dict[str, Row] = {}

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> AppUser:
        email = normalize(str(profile["email"]))
        # A unique index on the email column, in the database.
        if any(row.user.email == email for row in self.rows.values()):
            raise IdentityError(IdentityErrorCode.IDENTIFIER_TAKEN)
        user = AppUser(id=secrets.token_urlsafe(16), email=email)
        self.rows[user.id] = Row(user=user, credential=credential)
        return user

    async def find_by_identifier(self, identifier: str, /) -> AppUser | None:
        return await self.find_by_email(identifier)

    async def find_by_email(self, email: str, /) -> AppUser | None:
        email = normalize(email)
        return next((r.user for r in self.rows.values() if r.user.email == email), None)

    async def email_of(self, user: AppUser, /) -> str | None:
        row = self.rows.get(user.id)
        return row.user.email if row else None

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        # Read the primary, never a replica: sign-in re-reads after a lost
        # compare-and-set.
        row = self.rows.get(user_id)
        return row.credential if row else None

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        if row := self.rows.get(user_id):
            row.credential = credential

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        # One transaction: the credential, any imported hash, and
        # `DELETE FROM sessions WHERE user_id = $1`, answering the row count.
        if row := self.rows.get(user_id):
            row.credential, row.legacy_hash = credential, None
        return 0

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        # One UPDATE whose WHERE clause compares every credential field.
        row = self.rows.get(user_id)
        if row is None or row.credential != expected:
            return False
        if binding and binding.legacy_credential is not None:
            if row.legacy_hash != binding.legacy_credential:
                return False
        row.credential = credential
        return True

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        row = self.rows.get(user_id)
        if row and (email is None or normalize(email) == row.user.email):
            row.email_verified = True

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        row = self.rows.get(user_id)
        return row.legacy_hash if row else None

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        if row := self.rows.get(user_id):
            row.legacy_hash = None

-->
```python
import asyncio

from udibo.oauth2.identity import IdentityService
from udibo.oauth2.identity.migration import Pbkdf2Verifier, ScryptVerifier


def import_user(users: Users, email: str, legacy_hash: str) -> None:
    user = AppUser(id=email, email=email)
    users.rows[user.id] = Row(user=user, credential=None, legacy_hash=legacy_hash)


async def main() -> None:
    users = Users()
    # An imported Django user: a legacy hash and no native credential.
    import_user(
        users,
        "ada@example.com",
        "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
    )
    identity = IdentityService(users=users, legacy_verifiers=(Pbkdf2Verifier(), ScryptVerifier()))

    user = await identity.sign_in(
        identifier="ada@example.com", password="correct horse battery staple"
    )
    assert user is not None
    # The legacy hash is gone; the next sign-in uses the native credential.
    assert await users.get_legacy_credential(user.id) is None


asyncio.run(main())
```

The first verifier whose `can_verify` recognizes a hash checks it, so the
order only matters for your own verifiers with overlapping formats. Each
upgrade emits a `password.upgraded` event naming the verifier's `id`, which is
how you track progress.

## Bring your own verifier

For a format the package doesn't have, implement `LegacyPasswordVerifier`:
`id` names the format, `can_verify` cheaply recognizes its strings (never
raise on malformed input), and `verify` checks the password in constant time
and answers `True` only for a match. `parse_phc` reads strings in the PHC
format (`$id$param=value,...$salt$hash`).

```python
import hashlib

from udibo.oauth2.crypto import timing_safe_equal_string


class OldSha256:
    """The old system's salted SHA-256: `sha256$<salt>$<hex digest>`."""

    @property
    def id(self) -> str:
        return "old-sha256"

    def can_verify(self, phc: str, /) -> bool:
        return phc.startswith("sha256$") and phc.count("$") == 2

    async def verify(self, password: str, phc: str, /) -> bool:
        _, salt, expected = phc.split("$")
        computed = hashlib.sha256(f"{salt}{password}".encode()).hexdigest()
        return timing_safe_equal_string(computed, expected)
```

Raise `PasswordNotCheckedError` only when the password never left your
process, such as a remote checker whose circuit breaker is open: the sign-in
then fails without counting toward lockout. Once another system has seen the
password, report its answer, and treat a timeout as a wrong password. A
verifier that hashes with a slow algorithm, such as bcrypt, should run it
with `asyncio.to_thread` so it does not block the event loop.

## Bulk-import your users

Treat the export as password material: every hash is an offline-crackable
copy of a real password. Move it over an encrypted channel, keep it out of
logs and object storage, delete it once the import lands, and lock down any
endpoint that writes the legacy column, since whoever can write it can set a
hash they know for any account.

The import is your own insert: each user with their email, whether it was
verified, no native credential, and the old hash in the legacy column.
Before the cutover, check that your verifiers accept the exported hashes with
`await verify_legacy_password(verifiers, password, phc)` against a test
account whose password you know.

## Users with no hash to import

When the old system cannot export hashes but can still check a password, pass
`resolve_unknown_identifier` to the service. When a sign-in names an
identifier your store doesn't know, the service calls it with the identifier
and password to check the password against the old system and create the
account. The service then confirms that `find_by_identifier` finds the
account it returned and that the account's stored credential accepts the
password, so a resolver can never sign anyone into an account the password
doesn't open. It runs only after the sign-in throttle admits the attempt.

## Watch the migration

The `password.upgraded` event counts upgrades per format. When the count of
rows with a legacy hash stops falling, the users left are the ones who will
need a reset link.

## Moving between native password formats

**Check stored costs before enabling mixed reads.** The standalone PBKDF2
reader defaults to a 10,000,000 iteration limit. Higher stored costs fail
verification at that limit. An explicitly higher standalone writer cost raises its read limit too.
The mixed reader has a fixed PBKDF2 budget. Set its iteration count to at
least the largest native count already stored, including 100,000 for rows
without parameters. It defaults to 600,000 and cannot exceed 10,000,000.
Rows above that budget fail closed. Keep the same budget through rollback.

Every mixed native check, including a missing account, spends the configured
PBKDF2 count plus one padding iteration in two calls and runs Argon2id at
19, 32 and 64 MiB in sequence, each with two passes and one lane. Only the
matching profile can authenticate. Creating a credential spends the same
budget because the service also uses that operation for missing accounts.
Limit concurrent sign-ins before lookup and measure the full schedule under
load. Allow extra time for foreign verifiers when choosing a refusal floor.

Prefer Argon2id for new passwords. PBKDF2-SHA-256 at 600,000 iterations
remains the default. Where FIPS rules apply, use PBKDF2 with a validated
provider in its approved configuration. Algorithm choice alone does not
establish compliance.

Install the identity extra for argon2-cffi, which binds the reference implementation and runs outside the event loop.

The examples below assume 600,000 iterations. For a different budget,
set the `iterations` argument on every mixed reader, including the rollback build.
Deploy these readers everywhere with PBKDF2 writes first. Then select `MixedPasswordHasher(write_argon2id=True)`
to write Argon2id and upgrade verified PBKDF2 credentials at sign-in.
Switching the writer back to PBKDF2 stops new Argon2id writes and
preserves existing rows. Use `migrate_from_argon2id=True`
only for a deliberate return to PBKDF2. Dormant accounts need both readers.

Store and compare every credential field. Argon2id uses a 16-byte salt and
32-byte digest in lowercase hex, with algorithm `argon2id`, iterations `2`
and settings `v=19,m=32768,p=1` (32 MiB and one lane). The readers also
accept 19 and 64 MiB with these other parameters unchanged. PBKDF2 uses
the salt text literally. Absent parameters still mean 100,000 iterations.
Share the hasher, limit admission before account lookup, and measure the
refusal floor with the slowest accepted credential under load.
