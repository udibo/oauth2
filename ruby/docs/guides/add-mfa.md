# Add MFA

Require a recent authenticated session to enroll a factor. Render the
provisioning URI once on a private, uncached page. Confirmation consumes
the current TOTP step, so the next sign-in must use a new code.

```ruby
require "udibo/oauth2/identity"
require "udibo/oauth2/testing"

clock = Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(1_800_000_000))
totp = Udibo::OAuth2::Identity::Totp.new
mfa = Udibo::OAuth2::Identity::MfaService.new(clock: clock, totp: totp)
setup = mfa.start_enrollment("person", issuer: "Notes", account_name: "alex")
first = totp.code(setup.fetch(:secret), at: clock.now)
recovery = mfa.confirm_enrollment("person", first)
raise unless recovery
clock.advance(milliseconds: 30_000)
second = totp.code(setup.fetch(:secret), at: clock.now)
raise unless mfa.verify("person", second).fetch(:valid)
```

Only the test generates both codes locally. In the application the person
enters a code from their device. Show recovery codes once, protect them as
credentials and permit each only once. Persist the last accepted step
atomically. Reuse the rate limiter across calls and share it across workers.
Do not issue a token or establish the final application session while a
second factor is pending.
