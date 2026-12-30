# Email links and codes

Use IdentityService with mail delivery, a trusted public base URL and
shared limits. Respond to requests with the same message whether an
account exists or not. Queue delivery privately. Never record the complete
message in access logs, tracing or exception reports.

## Sign-in links

Configure TokenFlowService and a delivery callback. Generate a browser
proof with SignInLinkBinding::create(). Keep its secret nonce in the
initiating session and pass its public binding to requestSignInLink
with the account email. Show a confirmation page on GET so link previews
do not consume credentials. On confirmation, pass the token, session nonce
and requireBinding set to true to consumeSignInLink. Continue only for
SignInLinkConsumed. A successful result is single use.

## Sign-in codes

Supply IdentityOtpOptions and codeDelivery. Call requestSignInCode and
verifySignInCode with the same address. Preserve leading zeroes and wrap
the entered string in Secret. Check the return type before proceeding to
[a required second factor](add-mfa.md) or session creation. Failed and
expired attempts must end the flow.

Install the token-flows, otp and windows schemas. Use PdoTokenFlowStore,
PdoOtpStore and PdoWindowStore. Reuse the same OTP store for password
reset cleanup. Configure a shared mailLimiter to retain address-based
budgets between requests.

## Test delivery without sending mail

Capture one code in memory to exercise a round trip. In your application
deliver the message to the address in the message and read the submitted
code from the confirmation form.

Use 64-bit PHP 8.4. In an empty directory, run
`composer require udibo/oauth2:^0.10`. Save the code as `mail.php`
and run `php -d zend.assertions=1 mail.php`. It exits silently when the
captured code signs in the user who requested it.

```php
<?php
use Udibo\OAuth2\Identity\{CodeDeliveryMessage, IdentityOtpOptions};
use Udibo\OAuth2\Store\MemoryOtpStore;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{MemoryIdentitySessionService, MemoryIdentityUserStore};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Identity\{DefaultAccountLockout, DefaultRateLimiter, IdentityService};
use Udibo\OAuth2\Store\{MemoryLockoutStore, MemoryRateLimitStore};

require_once 'vendor/autoload.php';

$clock = new ManualClock(new DateTimeImmutable());
$users = new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock));

$inbox = null;
$identity = new IdentityService(
    $users,
    signInLimiter: new DefaultRateLimiter(new MemoryRateLimitStore()),
    lockout: new DefaultAccountLockout(new MemoryLockoutStore($clock), $clock),
    mailLimiter: new DefaultRateLimiter(new MemoryRateLimitStore()),
    otp: new IdentityOtpOptions(new MemoryOtpStore(), $clock),
    codeDelivery: static function (#[SensitiveParameter] CodeDeliveryMessage $mail) use (&$inbox): void {
        $inbox = $mail->code;
    },
);
$email = 'alice@example.test';
$user = $identity->signUp(['login' => 'alice', 'email' => $email], Secret::randomToken());
$identity->requestSignInCode($email);
assert($inbox instanceof Secret);
$result = $identity->verifySignInCode($email, $inbox);
assert($result?->userId === $user->id());
```
