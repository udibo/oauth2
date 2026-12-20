# Add social sign-in

Register the callback URL with the provider. Bind the transient record
to the initiating session and keep it out of the browser. This example
constructs a GitHub authorization request without contacting the provider.

With Ruby 3.4 or later and Bundler, run `bundle init` in an empty
directory, then `bundle add udibo-oauth2-identity --version "~> 0.2.0"`.
Save the first example as `provider.rb` and run
`bundle exec ruby provider.rb`. It exits silently after checking the
GitHub redirect host and the type of the saved sign-in state.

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

For storage across requests, use `flow.stored_transient` only inside an
encrypted, authenticated session adapter. The returned hash contains the
plaintext PKCE verifier when one is used. Preserve its string keys. Use
`flow.restore_transient` on the decrypted record before finishing sign-in.

Send the URL in a redirect response. At the callback, atomically take
the stored record and call `flow.finish(params: params, transient: record)`.
Preserve repeated callback parameters until validation. A failed exchange
should restart sign-in with new state.

Use the provider identity and subject as the account key. Require a
fresh authenticated session to link another identity. Never merge
accounts on an email match alone. For OpenID Connect, the flow validates
the ID token signature and checks that UserInfo refers to the same subject.
Treat provider failures as upstream failures and keep details private.

If the account already requires a second factor, [check its enrollment after the callback](add-mfa.md#connect-the-second-step-to-sign-in).
Keep the sign-in pending until the person completes that step.

## Configure Sign in with Apple

Keep the P-256 private key in the application's secret store. Build a
separate client assertion factory for each Services ID. Its cache is
process-local. The following example uses an ephemeral key for testing.

```ruby
require "udibo/oauth2/identity"

identity = Udibo::OAuth2::Identity
pem = OpenSSL::PKey::EC.generate("prime256v1").private_to_pem
factory = identity::AppleClientSecret.new(
  client_id: "com.example.app", team_id: "team", key_id: "key",
  private_key: Udibo::OAuth2::Secret.new(pem)
)
identity::ExternalAuthFlow.new(
  provider: "apple", client_id: "com.example.app", apple_client_secret: factory
)
```

Set `expires_in` and `renew_before` in seconds on the factory if your
deployment rotates keys more frequently. A call to `generate` makes a
fresh assertion without changing the cache.
