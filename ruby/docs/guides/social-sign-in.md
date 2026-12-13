# Add social sign-in

Register the callback URL with the provider. Bind the transient record
to the initiating session and keep it out of the browser. This example
constructs a GitHub authorization request without contacting the provider.

```ruby
require "udibo/oauth2/identity"

flow = Udibo::OAuth2::Identity::ExternalAuthFlow.new(
  provider: "github", client_id: "registered-client",
  client_secret: Udibo::OAuth2::Secret.new(SecureRandom.hex(32))
)
attempt = flow.start(redirect_uri: "https://app.example/auth/github")
raise unless URI.parse(attempt.fetch(:url).expose).host == "github.com"
raise unless attempt.fetch(:transient).is_a?(Udibo::OAuth2::Secret)
```

Send the URL in a redirect response. At the callback, atomically take
the stored record and call `flow.finish(params: params, transient: record)`.
Preserve repeated callback parameters until validation. A failed exchange
should restart sign-in with new state.

Use the provider identity and subject as the account key. Require a
fresh authenticated session to link another identity. Never merge
accounts on an email match alone. For OpenID Connect, the flow validates
the ID token signature and checks that UserInfo refers to the same subject.
Treat provider failures as upstream failures and keep details private.
