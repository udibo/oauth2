# Add a second factor

Require recent authentication before enrollment. Bind the user ID to the
verified session. Use MfaService to begin enrollment and show the provisioning
URI to that user over HTTPS. Keep the URI and secret out of logs and caches.


```php
<?php
use Udibo\OAuth2\Identity\{DefaultRateLimiter,MfaService};
use Udibo\OAuth2\Store\{MemoryMfaStore,MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

$clock = new ManualClock(new DateTimeImmutable());
$mfa = new MfaService(new MemoryMfaStore(), $clock, new DefaultRateLimiter(new MemoryRateLimitStore()));
$start = $mfa->startEnrollment('42', 'Reports', 'alice');
assert(!$mfa->isEnrolled('42'));
assert($start->otpauthUri->expose() !== '');
```

1. Accept the first code as a Secret. Call confirmEnrollment with the
   same account ID. A null result leaves enrollment incomplete.
2. Show recovery codes once. Require fresh authentication to regenerate
   them or disable MFA.
3. During sign-in, hold the primary authentication in a short-lived,
   browser-bound record. Call verify and create the session only for
   MfaVerified. Handle refusal and throttling without revealing the factor.

If the client requested an authorization code, [resume the pending
authorization request](host-an-authorization-server.md#add-interactive-authorization)
after verification. Ask for consent before granting the requested access.
A refused factor must leave the client without a code.

Use PdoMfaStore and a DefaultRateLimiter backed by PdoWindowStore in
production. MfaService requires a limiter because an in-memory budget starts
empty on every PHP-FPM request; MemoryRateLimitStore only suits one long-lived
worker or tests.
