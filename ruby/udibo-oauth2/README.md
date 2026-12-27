# Udibo OAuth2

Protect APIs with ResourceServer, connect a DirectClient or issue tokens with AuthorizationServer. The core gem includes a Rack 3 adapter and the key management CLI.

Ruby 3.4 or later is required. Keep all Udibo OAuth2 gems on the same version.

Before updating, follow the [0.x upgrade steps for Ruby](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Test a Ruby OAuth2 server in 20 lines

To check OpenID Connect discovery, give the issuer a signing key and
look up the public key set URL. This example uses the testing gem's
in-memory server and a key that lasts for one run.

In a new directory with Ruby 3.4 or later, run `bundle init` and
`bundle add udibo-oauth2-testing`. Save the code
as `issuer.rb` and run `bundle exec ruby issuer.rb`.

```ruby
require "json"
require "udibo/oauth2/testing"

oauth = Udibo::OAuth2
origin = "https://issuer.example"
issuer = oauth::Testing::MemoryAuthorizationServer.new(
  issuer: origin, require_oidc: true,
  signing_keys: [oauth::SigningKey.generate]
)

request = oauth::Request.new(
  method: "GET",
  url: "#{origin}/.well-known/openid-configuration"
)
response = issuer.call(request)
raise unless response.status == 200
metadata = JSON.parse(response.body)
raise unless metadata.fetch("issuer") == origin
raise unless metadata.fetch("jwks_uri") == "#{origin}/jwks"
puts metadata.fetch("jwks_uri")
```

Expect `https://issuer.example/jwks`. The request stays in process.
`require_oidc: true` makes construction fail if you omit the signing
keys. A persistent Ruby OpenID Connect provider needs durable storage
and a plan for rotating keys.

Use the [Ruby guides](https://www.udibo.com/docs/oauth2/ruby) to
[protect an API](https://www.udibo.com/docs/oauth2/ruby/guides/protect-an-api),
[test an authorization code exchange with PKCE](https://github.com/udibo/oauth2/blob/main/ruby/docs/guides/add-sign-in.md#test-authorization-code-flow-with-pkce-in-ruby)
or [compare who runs the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
