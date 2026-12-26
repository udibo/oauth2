# Add passkeys

Configure a relying party id and the exact origins where users interact
with your application. Keep the opaque ceremony id in the initiating
session. Send only the options to the browser. This example substitutes
a test authenticator for the browser and verifies real signatures.

With Ruby 3.4 or later and Bundler, run `bundle init` in an empty
directory, then `bundle add udibo-oauth2-identity`.
For the test authenticator, also run
`bundle add udibo-oauth2-testing`.
Save this example as `passkeys.rb` and run `bundle exec ruby passkeys.rb`.
It exits silently after registering a passkey and verifying the user.
Append the later examples to the same file in order to reuse the device.

```ruby
require "udibo/oauth2/identity"
require "udibo/oauth2/testing"

origin = "https://app.example.org"
service = Udibo::OAuth2::Identity::PasskeyService.new(
  rp_id: "example.org", rp_name: "Notes", origins: [origin], user_verification: "required"
)
device = Udibo::OAuth2::Testing::TestPasskeyAuthenticator.new(origin: origin)
start = service.start_registration(user_id: "person", name: "alex")
saved = service.finish_registration(
  ceremony_id: start.fetch(:ceremony_id), user_id: "person",
  response: device.register(start.fetch(:options))
)
raise unless saved.fetch(:status) == "registered"

challenge = service.start_authentication(user_id: "person")
result = service.finish_authentication(
  ceremony_id: challenge.fetch(:ceremony_id),
  response: device.authenticate(challenge.fetch(:options))
)
raise unless result.fetch(:status) == "verified" && result.fetch(:user_id) == "person"
```

Require reauthentication to add or remove a credential. Store challenges
with atomic take and expiry. Use a shared limiter for ceremony starts,
especially anonymous sign-in. Pass response bytes through unchanged and
reject repeated JSON members. Bind the application session to the verified
user id only after the credential counter update succeeds.

## Choose the relying party and origins

Use the smallest stable domain shared by the sign-in pages. For example,
`app.example.org` can use `app.example.org` or `example.org` as its relying
party ID. Moving to a different ID requires registering new credentials.
Keep the origin list narrow even if several sites share the parent domain.

| Setting | Value in the example | What it controls |
| --- | --- | --- |
| `rp_id` | `example.org` | The domain to which the authenticator binds the credential |
| `origins` | `["https://app.example.org"]` | Browser origins accepted for this application |
| `user_verification` | `"required"` | Require the authenticator to verify the person locally |
| `challenge_ttl_ms` | `300_000` by default | Server lifetime of one ceremony |

To sign in on a domain outside the relying party id, such as a customer's own
domain, pass its origin in `related_origins` and serve the same origins in the
`origins` array of `https://{rp_id}/.well-known/webauthn`. Browsers fetch that
file before they allow the ceremony.

Keep the user handle stable, opaque and between 1 and 64 bytes. Avoid
email addresses because they can change and expose personal information.
The service encodes the handle for WebAuthn. Supply the original string
when you start registration.

## Pass the options to the browser

1. Send `JSON.generate(start.fetch(:options))` from a CSRF-protected
   registration endpoint. Keep the ceremony ID in server-side storage
   associated with the authenticated session. Use a separate entry for
   each open tab.
2. In the browser, convert the JSON with
   `PublicKeyCredential.parseCreationOptionsFromJSON` and pass the
   result as `publicKey` to `navigator.credentials.create`.
3. POST the credential from `toJSON()` back to the same origin. Preserve
   the string keys and base64url values. Pass the response to
   `finish_registration` with the user ID from the session.
4. During sign-in, use `parseRequestOptionsFromJSON` and
   `navigator.credentials.get` instead. Handle cancellation without
   creating a session. Offer a new ceremony if the person tries again.

## Let the authenticator choose the account

Omit `user_id` to request a discoverable credential. Choose a rate-limit
key from trusted application context and use the same key for both
steps. The example supplies a test bucket. In production enforce limits
on public ceremony starts as well as on the final verification.

Append this block to `passkeys.rb` and run `bundle exec ruby passkeys.rb` again.

```ruby
bucket = "test-browser"
attempt = service.start_authentication(rate_limit_key: bucket)
answer = device.authenticate(attempt.fetch(:options))
verified = service.finish_authentication(
  ceremony_id: attempt.fetch(:ceremony_id), response: answer, rate_limit_key: bucket
)
raise unless verified.fetch(:status) == "verified"
account = verified.fetch(:user_id)
raise unless account == "person"
```

Load the account by the verified ID and apply your account status checks
before establishing a session. A ceremony is single use. If the record is
missing, expired or already consumed, start afresh with a new challenge.
Never retry the same assertion after a network timeout.

## Manage registered devices

List the credentials for the signed-in account. Give the user a recognizable
label and show the last use time if available. Keep public keys, counters
and credential IDs out of rendered labels. Scope changes to the current
user ID and require recent authentication for removal.

Append this block to `passkeys.rb` and run `bundle exec ruby passkeys.rb` again.

```ruby
identifier = saved.fetch(:passkey).fetch(:credential_id)
raise unless service.rename(account, identifier, "Work laptop")
entries = service.list(account)
raise unless entries.any? { |entry| entry.fetch(:name) == "Work laptop" }
```

Check that another sign-in method is available before removing the last
credential with `service.remove(account, identifier)`. Notify the person of
changes and offer a way to review active sessions. Removing a passkey does
not revoke sessions created earlier.

For multiple processes, inject shared implementations of `store:`,
`challenges:` and `rate_limiter:`. The credential store must enforce the
per-user cap on insert and conditionally update the counter against the
previous record. Run the [store contracts](testing.md) before deployment.
