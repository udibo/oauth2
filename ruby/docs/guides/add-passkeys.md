# Add passkeys

Configure a relying party id and the exact origins where users interact
with your application. Keep the opaque ceremony id in the initiating
session. Send only the options to the browser. This example substitutes
a test authenticator for the browser and verifies real signatures.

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
