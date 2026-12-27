# Upgrade existing passwords

Identify the format and cost parameters of the imported records before
choosing a verifier. Check a representative set in staging without
logging passwords, hashes or salts. Keep the legacy format separate
from new password creation.

Pass the required verifiers in the legacyVerifiers argument to
IdentityService. The first matching verifier decides the result. A successful
sign-in can replace the old credential with a hash from the current
PasswordHasherInterface. Use a store that checks the previous credential
atomically so a concurrent reset wins.

After the upgrade, repeat the [password sign-in check](add-login.md)
for the same account with the legacy verifier removed. Verify that the
account ID stays the same and a wrong password still fails.

| Imported format | Verifier |
| --- | --- |
| PBKDF2 from Django, Passlib or PHC | Pbkdf2Verifier |
| bcrypt | BcryptVerifier |
| Argon2 | Argon2Verifier |
| scrypt | ScryptVerifier |

The bounded native Argon2 and scrypt integrations require ext-ffi and,
respectively, libargon2.so.1 and libcrypto.so.3 on Linux. Check library
availability at startup. Leave resource caps enabled and require a reset
for unsupported records. Remove a verifier after its last record is gone.

## Verify the first successful login upgrades the hash

Generate a disposable bcrypt record to exercise the import path. A real
migration imports the existing hash and receives the password only when
the user signs in.

In an empty folder, run `composer require udibo/oauth2`. Save the following
as `upgrade.php` and run `php -d zend.assertions=1 upgrade.php`.

```php
<?php
require_once 'vendor/autoload.php';
use Udibo\OAuth2\Identity\BcryptVerifier;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{MemoryIdentitySessionService, MemoryIdentityUserStore};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Identity\{DefaultAccountLockout, DefaultRateLimiter, IdentityService};
use Udibo\OAuth2\Store\{MemoryLockoutStore, MemoryRateLimitStore};

$clock = new ManualClock(new DateTimeImmutable());
$users = new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock));

$password = Secret::randomToken();
$legacy = new Secret(password_hash($password->expose(), PASSWORD_BCRYPT));
$user = $users->import(['login' => 'alice'], $legacy);
$identity = new IdentityService(
    $users,
    signInLimiter: new DefaultRateLimiter(new MemoryRateLimitStore()),
    lockout: new DefaultAccountLockout(new MemoryLockoutStore($clock), $clock),
    legacyVerifiers: [new BcryptVerifier()],
);
assert($users->getCredential($user->id()) === null);
$verified = $identity->signIn('alice', $password);
assert($verified?->id() === $user->id());
assert($users->getCredential($user->id()) !== null);
```

## Moving between native password formats

**Check stored costs before enabling mixed reads.** The standalone PBKDF2
reader defaults to a 10,000,000 iteration limit. Higher stored costs fail
verification at that limit. PHP also limits writes to that cost.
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

Use ext-sodium for its built-in Argon2id support. Password::hash still produces its existing sodium PHC string. The Identity service uses the portable credential fields. Limit the number of PHP workers to bound simultaneous checks.

The examples below assume 600,000 iterations. For a different budget,
set the `iterations` argument on every mixed reader, including the rollback build.
Deploy these readers everywhere with PBKDF2 writes first. Then select `new MixedPasswordHasher(writeArgon2id: true)`
to write Argon2id and upgrade verified PBKDF2 credentials at sign-in.
Switching the writer back to PBKDF2 stops new Argon2id writes and
preserves existing rows. Use `migrateFromArgon2id: true`
only for a deliberate return to PBKDF2. Dormant accounts need both readers.

Store and compare every credential field. Argon2id uses a 16-byte salt and
32-byte digest in lowercase hex, with algorithm `argon2id`, iterations `2`
and settings `v=19,m=32768,p=1` (32 MiB and one lane). The readers also
accept 19 and 64 MiB with these other parameters unchanged. PBKDF2 uses
the salt text literally. Absent parameters still mean 100,000 iterations.
Share the hasher, limit admission before account lookup, and measure the
refusal floor with the slowest accepted credential under load.

For an existing interactive hash from `Crypto\Password::hash`, use
`Argon2idPasswordHasher::fromSodium($stored)` to convert its PHC encoding
without knowing the password. This preserves the 64 MiB profile.
