# Add MFA

Require a recent authenticated session to enroll a factor. Render the
provisioning URI once on a private, uncached page. Confirmation consumes
the current TOTP step, so the next sign-in must use a new code.

With Ruby 3.4 or later and Bundler, run `bundle init` in an empty
directory, then `bundle add udibo-oauth2-identity`.
For the test clock, also run
`bundle add udibo-oauth2-testing`.
Save the example as `mfa.rb` and run `bundle exec ruby mfa.rb`. It exits
silently when the code from the next time step passes. Append the later
examples to the same file in order so they share the enrollment.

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

## Connect the second step to sign-in

After the primary credential succeeds, read `mfa.enrollment_status(user_id)`.
For an active factor, keep a short-lived pending sign-in on the server.
Bind it to the browser and the authenticated user ID. Accept only the code
and the chosen method from the form. Apply CSRF protection to that form.

| State | Action |
| --- | --- |
| `:none` | Offer enrollment. If MFA is required, limit the session to setup. |
| `:pending` | Ask for the first code. A staged secret does not prove possession. |
| `:active` | Require a new code or a recovery code before completing sign-in. |

Read `:valid` explicitly. A refusal is a nonempty Ruby hash, so testing the
result itself as a boolean would accept a failed check. Consume the pending
sign-in atomically on success, rotate the session ID and then resume the
original request. Keep any return path local to the application.

If your app issues OAuth tokens, [resume the browser flow](host-an-authorization-server.md#enable-the-browser-flow)
with the authenticated account. Ask for consent before granting the client
access. A valid second factor only completes the authentication step.

## Offer recovery codes

Give the person a separate recovery form. Wrap their input in
`Udibo::OAuth2::Secret` at the form boundary. This example uses one of
the wrapped codes from enrollment above. The second attempt must fail.

Append this block to `mfa.rb` and run `bundle exec ruby mfa.rb` again.

```ruby
user_id = "person"
code = recovery.fetch(0)
decision = mfa.verify(user_id, code, method: :recovery)
raise unless decision.fetch(:valid) && decision.fetch(:method) == "recovery"
raise unless decision.fetch(:remaining_recovery_codes) == recovery.length - 1
raise if mfa.verify(user_id, code, method: :recovery).fetch(:valid)
```

After a recovery sign-in, help the person check their devices. Require
fresh authentication before replacing the codes. Rotation invalidates
every unused code from the old set. Deliver the new set on a private page
with `Cache-Control: no-store`. Never put the codes in flash messages,
analytics events or email.

Append this block to `mfa.rb` and run `bundle exec ruby mfa.rb` again.

```ruby
replacement = mfa.regenerate_recovery_codes(user_id)
raise unless replacement.length == recovery.length
raise if mfa.verify(user_id, recovery.fetch(1), method: :recovery).fetch(:valid)
```

## Handle a temporary refusal

The default limiter permits ten attempts per 15-minute window. Keep the
same service instance between requests. A production deployment with
multiple workers needs shared storage for both the limiter and the
enrollments. A transaction must protect step advancement, spending one
recovery code and replacing the recovery set against concurrent writes.

Return the retry delay in whole seconds rounded up. This adapter returns
empty Rack responses so the caller can use the same generic failure
page for invalid and replayed codes.

Append this block to `mfa.rb` and run `bundle exec ruby mfa.rb` again.

```ruby
check = lambda do |account, submitted|
  result = mfa.verify(account, submitted, method: :totp)
  [result.fetch(:valid) ? 204 : 401, { "cache-control" => "no-store" }, []]
rescue Udibo::OAuth2::Identity::Error => error
  raise unless error.code == "rate_limited"

  seconds = (error.retry_after_ms + 999) / 1_000
  [429, { "retry-after" => seconds.to_s, "cache-control" => "no-store" }, []]
end

clock.advance(milliseconds: 30_000)
submitted = totp.code(setup.fetch(:secret), at: clock.now)
raise unless check.call(user_id, submitted).first == 204
raise unless check.call(user_id, submitted).first == 401
9.times { check.call(user_id, submitted) }
status, headers, = check.call(user_id, submitted)
raise unless status == 429 && headers.fetch("retry-after").to_i.positive?
```

For a lost device and no remaining recovery code, use your account
recovery policy. Require independent proof of ownership before calling
`mfa.disable`. Notify the account owner and revoke existing sessions
when a factor is removed.
