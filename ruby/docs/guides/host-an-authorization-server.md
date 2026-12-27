# Host an authorization server

Use this path when your application owns the accounts and decides which
clients may access its API. Start with the grants you need. A code flow
requires a login decision, registered redirects, a code store and atomic
exchange support. Refresh rotation needs its own store operations.

Already running OAuth on Rails with another gem? Compare
[Doorkeeper alternatives](https://www.udibo.com/docs/identity/compare/doorkeeper-alternatives).

For OpenID Connect, [test discovery with a signing key](../../README.md#test-a-ruby-oauth2-server-in-20-lines)
and check the public key set URL before mounting the issuer in Rails.

## Wire the services

This example enables only client credentials. It uses the memory services
for a local integration check. It deliberately has no registered clients.

In an empty folder run `bundle init` and `bundle add udibo-oauth2-testing`.
Save the example as `issuer.rb` and run `bundle exec ruby issuer.rb`.

```ruby
require "udibo/oauth2/testing"

oauth = Udibo::OAuth2
clock = oauth::Clock.new
users = oauth::Testing::MemoryUserService.new
clients = oauth::Testing::MemoryClientService.new(users: users)
tokens = oauth::Testing::MemoryTokenStore.new(users: users, clients: clients, clock: clock)
server = oauth::AuthorizationServer.new(
  issuer: "https://issuer.example", clients: clients, tokens: tokens, clock: clock,
  client_credentials: true, scopes: oauth::Scope.parse("notes:read")
)
metadata = server.call(oauth::Request.new(
  method: "GET", url: "https://issuer.example/.well-known/oauth-authorization-server"
))
raise unless JSON.parse(metadata.body).fetch("grant_types_supported") == ["client_credentials"]
```

The issuer must match the public URL. Route requests to the handler without
normalizing away repeated form values. Preserve the response status, cache
headers, body and every authentication challenge.

## Mount on Rack

Pass the public origin without a path. Preserve the original Host field
at your reverse proxy. The adapter checks it before reading the body
and uses the configured scheme even when TLS ends at the proxy.

Append this block to `issuer.rb` so it shares the server above.

```ruby
app = oauth::Rack::Endpoint.new(server, origin: "https://issuer.example")
status, _, _ = app.call("REQUEST_METHOD" => "GET", "HTTP_HOST" => "issuer.example",
                        "PATH_INFO" => "/.well-known/oauth-authorization-server")
raise unless status == 200
```

For Rails, [test discovery through the router](rails.md).

## Test a client credentials grant in Ruby

What happens when a worker asks for more access than your issuer allows?
This separate in-process test registers a confidential client for the
client credentials grant. The issuer supports only `notes:read`. The
worker asks for write access first, then retries with read access.

With Ruby 3.4 or later, run `bundle init` in an empty directory and
`bundle add udibo-oauth2-testing`. Save this file as
`worker.rb` and run `bundle exec ruby worker.rb`.

```ruby
require "json"
require "securerandom"
require "udibo/oauth2/testing"

oauth = Udibo::OAuth2
origin = "https://issuer.example"
secret = oauth::Secret.new(SecureRandom.hex(32))
worker = Data.define(
  :id, :grant_types, :token_endpoint_auth_method,
  :access_token_format, :dpop_bound_access_tokens
).new("worker", ["client_credentials"], "client_secret_basic", "opaque", false)

issuer = oauth::Testing::MemoryAuthorizationServer.new(
  issuer: origin, clients: [{ client: worker, secret: secret }],
  client_credentials: true, authorization_code: false,
  refresh_token: false, device_code: false,
  scopes: oauth::Scope.parse("notes:read")
)
request_token = lambda do |scope|
  request = oauth::Request.new(
    method: "POST", url: "#{origin}/token",
    headers: [
      ["authorization", oauth::Basic.encode(worker.id, secret)],
      ["content-type", "application/x-www-form-urlencoded"]
    ],
    body: URI.encode_www_form(grant_type: "client_credentials", scope: scope)
  )
  issuer.call(request)
end

write = request_token.call("notes:write")
raise unless write.status == 400 && JSON.parse(write.body).fetch("error") == "invalid_scope"
read = request_token.call("notes:read")
raise unless read.status == 200
result = JSON.parse(read.body)
raise unless result.fetch("token_type") == "Bearer" && result.fetch("scope") == "notes:read"
saved = issuer.services.fetch(:tokens).get_token(result.fetch("access_token"))
raise unless saved.client.id == worker.id && saved.user.nil?
raise unless saved.scope.to_s == "notes:read"
puts [write.status, read.status, saved.scope].join(" ")
```

Expect `400 200 notes:read`. The first request authenticates the worker,
but the token endpoint rejects the unknown scope with `invalid_scope`.
The second succeeds. The test looks up the opaque token in the issuing
store and checks the client ID, granted scope and absence of a user.
The worker has no service account attached in this example.

Run `bundle info udibo-oauth2 --version` and
`bundle info udibo-oauth2-testing --version` to see which versions
produced this result. They should match. Keep `Gemfile.lock` to repeat
the check with the same versions.

The `scopes:` option sets the issuer's vocabulary. To restrict which
clients can use a supported scope, enforce that decision in your token
policy. At the API, [check the scope on each route](protect-an-api.md).
Keep the authorization header and token response out of logs.

## Enable the browser flow

[Test an authorization code exchange with S256 PKCE](add-sign-in.md#test-authorization-code-flow-with-pkce-in-ruby)
using an in-memory issuer and a server-side client. In Rails,
[test the authorization endpoint](rails.md#test-the-oauth-authorization-endpoint-in-rails)
with both a refusal and an approval.

Keep S256 PKCE enabled. Public clients always need a challenge. Setting
`require_pkce: false` allows a confidential client to omit it only with
a signed ID token. Configure signing keys, request and grant `openid`,
and send a fresh nonce at authorization. Save the nonce in the browser's
session. Authenticate the client at redemption, then verify the ID token
and compare its nonce with the saved value before using any tokens.

Register exact callbacks. Authenticate the user, bind the pending request
to the initiating browser and require consent before returning a login
decision. Never derive the subject or approval from query fields. Provide
persistent signing keys to issue ID tokens. Keep old verification keys
available through the last token lifetime and discovery cache window.

Choose how to authenticate the person before asking for consent.
The [password example](add-login.md) checks that a returning user has the
same account ID.
For a passwordless flow, [verify a passkey](add-passkeys.md) or
[confirm an emailed code](passwordless.md). A successful sign-in alone
does not authorize the client to read the person's notes.

The [Rails example](../../examples/app-with-own-auth/README.md) demonstrates
a one-client approval form. Before deployment replace memory state with
durable services, [run the contracts](testing.md) and review the
[extension points](../extension-points.md).

## Rotate signing keys

Pass a key provider as `signing_keys:` to the server. Load the wrapped
private JSON produced by `udibo-oauth2 rotate` with
`RotatingSigningKeyProvider.load`. For an application that loads keys
individually, build the provider directly.

```ruby
require "udibo/oauth2"

old = Udibo::OAuth2::SigningKey.generate
current = Udibo::OAuth2::SigningKey.generate
provider = Udibo::OAuth2::RotatingSigningKeyProvider.new(
  current: [current], previous: [old]
)
raise unless provider.signing_key.equal?(current)
raise unless provider.public_jwks.fetch("keys").size == 2
```

Only current keys can sign. Publish the new public key before switching
signers so caches can refresh. Keep the retired public key available for
the full token lifetime plus clock skew after the last signer switches.
The first current key is the default. Assign one current key per algorithm
and a distinct key ID to each key.

## Check header sizes before deployment

Run the size check with representative claims when a client changes
algorithm or requests additional profile fields. Use the smallest header
limit along the path to your application.

```ruby
require "udibo/oauth2"

app = Data.define(:id, :access_token_format, :access_token_signed_response_alg,
                  :id_token_signed_response_alg).new("notes", "jwt", "ES256", "ES256")
keys = Udibo::OAuth2::StaticSigningKeyProvider.new([Udibo::OAuth2::SigningKey.generate])
sizes = Udibo::OAuth2.check_client_token_sizes(
  app, issuer: "https://issuer.example", signing_keys: keys,
  audience: "https://notes.example", scope: "notes:read",
  access_token_claims: { "roles" => ["editor"] }
)
raise unless sizes.fetch(:access_token).fetch(:bytes).positive?
```

The check raises ArgumentError if a sample exceeds the configured limit.
Real tokens may carry longer values. The JWT generator checks the actual
size again before issuance.

## Check authentication freshness

The login callable receives the registered client and the authorization
parameters. Use `AuthenticationRequest.new(params).satisfied_by?(login, clock: clock)`
to decide whether you can reuse a session. Supply the original sign-in time
in `login["auth_time"]` as Unix seconds. An authorization request with
`max_age` needs that timestamp. Set `login["reauthenticated"]` to true only
after fresh authentication for this request. Both `prompt=login` and
`max_age=0` require that explicit result. The server checks the result
again before issuing a code.

## Present consent

Pass a callable as `consent:` to separate the approval screen from login.
It receives the registered client, signed-in user, policy-filtered scope,
authentication request, resource and actor as keywords. Approve with
`:approve`, deny with `:deny`, or return a Scope to grant fewer permissions.
The server intersects the selection with the scope shown to the user.

Both login and consent can return a core Response to show a page. When
`prompt=none` forbids interaction, the server redirects with the appropriate
OAuth error instead. Bind approval to the current session and protect the
submission against CSRF before resuming the authorization request.

## Observe revocation

Use `on_code_reuse:` to observe revocation after a code is replayed. The
callback receives the client and a SHA-256 digest of the code. Keep the
digest private. Use `on_token_reuse:` for refresh replay and
`on_rotated_out_revocation:` for explicit revocation of a token that has
already rotated. Each receives a frozen hash with the client, user,
family ID and whether revocation removed a live member. Do not log these
records. A failed notification cannot undo a revocation.

Keep `replay_grace_seconds:` at its zero default unless a client needs
a bounded window for overlapping refreshes. A replay still fails during
that window. The server spares the replacement only when the store
confirms both the rotation time and a live successor. Explicit revocation
never uses this grace period.

## End a browser session

Use the `end_session:` callback to compare the current browser session
with the subject of a verified ID token hint. A hint can be stale or
copied. Never use it to select another session. Treat `:logout_hint` as
untrusted input. If the subjects disagree, return `{ refused: true }`.
The server suppresses the caller's redirect and any cookie-clearing
headers in that case.

On success, end the current session and return `:headers` as an array
of field pairs. Repeat the Set-Cookie field for each cookie. The server
owns the redirect and checks the relying party's registered URI. Use
`:fallback` only for an application-configured destination.

## Delegate access

Enable token exchange with a `token_exchange:` callable. Its frozen context
includes the authenticated client, subject token, optional actor token, actor
chain, accepted scope and resource. Return true only when that actor may act
for that subject. The default depth limit is four. A separate `impersonation:`
decision can omit the new actor from the issued token. Keep it off unless
the application explicitly requires impersonation.

The `on_exchange:` callback receives an outcome of `:issued` or `:refused`
and the available audit fields. A refusal includes an error code. Avoid
logging full client and user objects.

Use `resource_indicators:` for a fixed array of allowed resource URIs or
`resource_policy:` for a decision based on the `client:`, `user:`, `resource:`,
`scope:` and `grant_type:` keywords. The policy must explicitly return true,
including for an absent resource. Code redemption and refresh preserve the
original resource binding.

## OpenID Connect claims and size limits

Set `require_oidc: true` to reject startup without a signing key provider.
The `claims:` callable receives the user, granted scope and authentication
context. Return a hash with string keys. Release only claims appropriate
to the scope. The server sets the subject from the user id. Use the
recorded authentication methods when the application needs to report them.

```ruby
claims = lambda do |user, scope, context|
  result = {}
  result["name"] = user.name if scope&.include?("profile")
  result["amr"] = context["amr"] if context && context["amr"]
  result
end
person = Data.define(:name).new("Alex")
raise unless claims.call(person, nil, { "amr" => ["pwd"] }) == { "amr" => ["pwd"] }
```

The default `max_id_token_bytes` is 3900. If a signed ID token exceeds
the limit, initial issuance fails before the store commit. A refresh
omits the oversized ID token and logs the omission. Pass a standard
Ruby logger with `logger:` to collect these messages.

## Bind a code to a DPoP key

With `dpop:` enabled, send one `dpop_jkt` alongside PKCE at `/authorize`.
Use the unpadded base64url SHA-256 JWK thumbprint of the public key.
Malformed or repeated values give `invalid_request`. Sign the token request's
DPoP proof with that key. A missing proof or a different key gives
`invalid_grant`. A token form field cannot supply the binding.

Persist `AuthorizationCode#dpop_jkt` exactly through both `save` and `get`.
The server checks both before returning the code. Pass `supports_dpop_jkt: true`
to `Contracts.authorization_code_service` to test a custom store.
