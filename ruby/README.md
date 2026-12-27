# Udibo OAuth2 for Ruby

Protect an API, sign users in with OpenID Connect or issue tokens for your
own application. Ruby 3.4 and later are supported. Install with
`bundle add udibo-oauth2` from [RubyGems](https://rubygems.org/gems/udibo-oauth2).

1. [Protect an API](docs/guides/protect-an-api.md) with a resource server.
   Keep the token reader in your application and require a scope per action.
2. [Add sign-in](docs/guides/add-sign-in.md) with a backend that keeps access
   tokens off the browser. If you want managed accounts, [use Udibo](docs/guides/use-udibo.md).
3. [Host an authorization server](docs/guides/host-an-authorization-server.md)
   with application-owned users, clients and atomic token storage.

The core gem uses the [MIT license](https://github.com/udibo/oauth2/blob/7804a8e401a4c2cb6621a46b3283dd5c598e91f8/ruby/udibo-oauth2/LICENSE).
Review the [0.2.0 release from December 19, 2026](https://github.com/udibo/oauth2/commit/7804a8e401a4c2cb6621a46b3283dd5c598e91f8)
and [test a worker’s token request](docs/guides/host-an-authorization-server.md#test-a-client-credentials-grant-in-ruby)
with the versions in your bundle.

From this directory run `bundle install`, then `bundle exec ruby examples/test.rb`
for the three application flows. The [quickstart](docs/quickstart.md)
runs offline. See the [guide index](docs/index.md), [Rails example](examples/app-with-own-auth/README.md),
[stability policy](docs/stability.md) and [implementation tracker](https://github.com/udibo/oauth2/issues/711).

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

| Task | Start here |
| --- | --- |
| Mount an issuer in Rails | [Check discovery through the Rails router](docs/guides/rails.md) |
| Sign in from a Ruby server | [Exchange an authorization code with S256 PKCE](docs/guides/add-sign-in.md#test-authorization-code-flow-with-pkce-in-ruby) |
| Implement an issuer on Rack | [Choose grants, stores and signing keys](docs/guides/host-an-authorization-server.md) |

Browse the [Ruby guides](https://www.udibo.com/docs/oauth2/ruby)
or [compare who hosts and maintains the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
