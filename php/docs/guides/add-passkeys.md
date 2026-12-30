# Add passkeys

Choose the relying-party ID and allowed origins from trusted configuration.
Bind registration to a recently authenticated user. Use a stable, opaque
handle of at most 64 bytes. The example starts a single registration.

To sign in on a domain outside the relying-party ID, such as a customer's own
domain, pass its origin in `relatedOrigins` and serve the same origins in the
`origins` array of `https://{id}/.well-known/webauthn`; browsers fetch that
file first.

To run the example with 64-bit PHP 8.4, start in an empty directory
and run `composer require udibo/oauth2:^0.10`. Save the code as
`registration.php` and run `php -d zend.assertions=1 registration.php`.
A silent exit means the service created a challenge. Completing
registration still requires a response from an authenticator.

```php
<?php
use Udibo\OAuth2\Identity\{DefaultRateLimiter,PasskeyRelyingParty,PasskeyService,PasskeyUser};
use Udibo\OAuth2\Store\{MemoryPasskeyStore,MemoryPasskeyChallengeStore,MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

require_once 'vendor/autoload.php';

$clock = new ManualClock(new DateTimeImmutable());
$limits = new DefaultRateLimiter(new MemoryRateLimitStore());
$keys = new PasskeyService(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore($clock), $clock, rateLimiter: $limits);
$rp = new PasskeyRelyingParty('app.example', 'Reports', ['https://app.example']);
$start = $keys->startRegistration($rp, new PasskeyUser('42', 'alice'), rateLimitKey: 'registration:42');
assert(isset($start->options['challenge']));
```

Keep ceremonyId bound to the browser session. Send only the options to
the browser. Submit the credential response to finishRegistration with
the same relying party, handle and ceremony ID. Accept PasskeyRegistered
and show a generic error for a refusal.

For sign-in, call startAuthentication and finishAuthentication. Supply a
stable rateLimitKey for the caller and establish the account only from
PasskeyVerified. Require user verification when your policy needs it.

For a browser sign-in, [rotate the session ID](add-login.md#connect-the-browser)
after all required checks pass. Test a refused assertion in a signed-out
browser and verify that it stays signed out.

Limit both start endpoints before issuing challenges. The assertion
limiter alone does not cap starts. Use PdoPasskeyStore,
PdoPasskeyChallengeStore and a shared PdoWindowStore for multiple workers.
