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
