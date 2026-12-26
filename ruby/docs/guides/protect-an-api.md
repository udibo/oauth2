# Protect an API

Build one resource server for the API and share it across request threads.
Its reader must return a token trusted for this resource or nil. If the
reader validates signed tokens, pin the issuer, audience, algorithm and
trusted key source. If it reads opaque credentials, look them up by digest.

To see when the API returns `401`, `403` or `200`,
[run the Ruby quickstart](../quickstart.md) before adding Rack.

## A Rack boundary

Pass the fixed public origin from deployment configuration. The adapter
reads the request once and preserves separate response fields. This
example exercises the anonymous path without a network dependency.

```ruby
require "udibo/oauth2"

reader = Object.new
def reader.get_token(_presented) = nil
server = Udibo::OAuth2::ResourceServer.new(token_reader: reader)
notes = lambda do |env|
  token = env.fetch(Udibo::OAuth2::Rack::Protection::TOKEN)
  [200, { "content-type" => "application/json", "cache-control" => "no-store" },
   [JSON.generate(client: token.client.id)]]
end
protected_notes = Udibo::OAuth2::Rack::Protection.new(
  notes, server: server, origin: "https://api.example", scope: "notes:read"
)
status, headers, = protected_notes.call("REQUEST_METHOD"=>"GET", "PATH_INFO"=>"/notes")
raise unless status == 401 && headers.key?("www-authenticate")
```

Reject oversized bodies at your web boundary. Keep the challenge on a
401 response. For DPoP configure a verifier with a shared replay store
and the correct public URL. A sender-bound token cannot be used as Bearer.

## A Rails action

In a Rails application, run `bundle add udibo-oauth2-rails`. To try this
in an empty directory, run `bundle init`, `bundle add udibo-oauth2-rails`
and `bundle add actionpack railties --version "~> 8.1.0"`. Save the code
as `controller.rb` and run `bundle exec ruby controller.rb`.

Include the controller concern and limit the filter to the protected
actions. Use a trusted claims resolver to enforce additional permissions.
The subject must also have access to the specific record.

```ruby
require "udibo/oauth2/rails"

reader = Object.new
def reader.get_token(_presented) = nil
server = Udibo::OAuth2::ResourceServer.new(token_reader: reader)
controller = Class.new(ActionController::API) do
  include Udibo::OAuth2::Rails::Controller
  require_oauth2 server, origin: "https://api.example", scope: "notes:read", only: :index
  def index
    render json: { client: oauth_token.client.id }
  end
end
raise unless controller.action_methods.include?("index")
```

The [notes API](../../examples/api-service/README.md) exercises authorized,
anonymous and insufficient-scope requests. The [Udibo guide](use-udibo.md)
shows how to check a specific organization.

## Read tokens from an external issuer

For JWT access tokens, pin the issuer, expected audience and supported
algorithms. The reader discovers the key set over HTTPS and shares it
across threads. The application callbacks receive verified claims. Look
up application records there when a subject or client must be registered
locally.

```ruby
require "udibo/oauth2"

model = Data.define(:id)
jwt = Udibo::OAuth2::JwksTokenReader.new(
  issuer: "https://issuer.example", audience: "https://api.example",
  algorithms: ["RS256", "ES256"],
  get_client: ->(claims) { model.new(claims.fetch("client_id")) },
  get_user: ->(claims) { model.new(claims.fetch("sub")) }
)
api = Udibo::OAuth2::ResourceServer.new(token_reader: jwt)
raise unless api.is_a?(Udibo::OAuth2::ResourceServer)
```

Opaque tokens require an `IntrospectionTokenReader` with the API's own
confidential client credentials. The issuer must restrict the answer to
tokens intended for this API. If it serves several resources, validate
the returned audience in the mapper before accepting the token.

For a migration, combine the readers with `CombinedTokenReader.new(jwt: jwt,
introspection: opaque)`. The header selects a verification path. A failed
JWT verification stays failed. Keep the reader's `types` and the combined
reader's `jwt_types` aligned when accepting custom token types.

## Test JWT access tokens through Rack

Check that a signed token for another API cannot reach the Rack app,
even when it carries `notes:read`. The following program calls the middleware
through [Rack::MockRequest](https://github.com/rack/rack/blob/main/lib/rack/mock_request.rb).
The issuer generates an ephemeral key. The API's transport returns only its
public JWK and refuses requests for any other key URL.

Use Ruby 3.4 or later with the `udibo-oauth2` and `rack` 3 gems in your
bundle. Save the code as `notes.rb` and run `bundle exec ruby notes.rb`.

```ruby
require "json"
require "rack/mock"
require "udibo/oauth2"

oauth = Udibo::OAuth2
issuer = "https://issuer.example"
audience = "https://notes.example"
key = oauth::SigningKey.generate(algorithm: "ES256")
provider = oauth::StaticSigningKeyProvider.new([key])
generator = oauth::JwtTokenGenerator.new(issuer: issuer, signing_keys: provider)
client = Data.define(:id, :access_token_format, :access_token_signed_response_alg)
             .new("worker", "jwt", "ES256")

key_url = "#{issuer}/jwks"
public_keys = JSON.generate(keys: [key.public_jwk])
transport = lambda do |request, **|
  raise unless request.url == key_url

  oauth::Response.new(status: 200, body: public_keys)
end
reader = oauth::JwksTokenReader.new(
  issuer: issuer, audience: audience, algorithms: ["ES256"],
  jwks_uri: key_url, transport: transport,
  get_client: ->(claims) { client if claims.fetch("client_id") == client.id }
)
api = oauth::ResourceServer.new(token_reader: reader)
calls = []
notes = lambda do |env|
  token = env.fetch(oauth::Rack::Protection::TOKEN)
  calls << token.client.id
  [200, { "content-type" => "application/json" }, ["[]"]]
end
guard = oauth::Rack::Protection.new(notes, server: api, origin: audience, scope: "notes:read")
http = Rack::MockRequest.new(guard)
read = lambda do |resource, scope|
  token = generator.generate_access_token(
    client: client, resource: resource, scope: oauth::Scope.parse(scope)
  )
  http.get("/notes", "HTTP_AUTHORIZATION" => "Bearer #{token.expose}")
end

other = read.call("https://billing.example", "notes:read")
raise unless other.status == 401 && other["www-authenticate"].include?("invalid_token")
denied = read.call(audience, "notes:write")
raise unless denied.status == 403 && denied["www-authenticate"].include?("insufficient_scope")
ok = read.call(audience, "notes:read")
raise unless ok.status == 200 && calls == ["worker"]
puts [other.status, denied.status, ok.status].join(" ")
```

The output is `401 403 200`. The billing token fails the audience check.
The write token names this API but lacks the read scope. Only the last
request reaches the app, so `calls` contains the verified client ID once.
This worker has no signed-in user.

In a live Rack service, keep the signing key and token generator on the
issuer. Give the reader the trusted issuer and API audience, and remove
the example's transport to fetch the public keys over HTTPS. Keep a single
reader for requests sharing the same trust settings.

## Check an MCP route with OAuth in Ruby

For a remote MCP server, pass `https://notes.example` as the Rack
origin. Use `https://notes.example/mcp` as the token audience and the
`resource` in [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728).
The application publishes the metadata and points to it in the Bearer
challenge. `Rack::Protection` checks the token and the scope before
calling the app.

Append this to [`notes.rb`](#test-jwt-access-tokens-through-rack) and
run `bundle exec ruby notes.rb` again. It reuses the in-memory issuer,
test client and public key transport. The test accepts only `POST`
with `application/json` at `/mcp`. The worker needs `notes:read`.

```ruby
origin = "https://notes.example"
resource = "#{origin}/mcp"
metadata = "/.well-known/oauth-protected-resource/mcp"
read_scope = "notes:read"
reader = oauth::JwksTokenReader.new(
  issuer: issuer, audience: resource, algorithms: ["ES256"],
  jwks_uri: key_url, transport: transport,
  get_client: ->(claims) { client if claims.fetch("client_id") == client.id }
)

calls = []
endpoint = lambda do |env|
  verified = env.fetch(oauth::Rack::Protection::TOKEN)
  calls << verified.client.id
  [204, {}, []]
end
api = oauth::ResourceServer.new(token_reader: reader)
guard = oauth::Rack::Protection.new(endpoint, server: api, origin: origin, scope: read_scope)
router = lambda do |env|
  case [env.fetch("REQUEST_METHOD"), env.fetch("PATH_INFO")]
  when ["GET", metadata]
    doc = {
      resource: resource, authorization_servers: [issuer],
      scopes_supported: [read_scope], bearer_methods_supported: ["header"]
    }
    [200, {"content-type" => "application/json"}, [JSON.generate(doc)]]
  when ["POST", "/mcp"]
    next [415, {}, []] unless env["CONTENT_TYPE"] == "application/json"

    status, headers, body = guard.call(env)
    challenge = headers["www-authenticate"]
    if [401, 403].include?(status) && challenge.is_a?(String) &&
       challenge.start_with?("Bearer ") && !challenge.include?("resource_metadata=")
      challenge += %(, resource_metadata="#{origin}#{metadata}")
      challenge += %(, scope="#{read_scope}") if status == 401 && !challenge.include?("scope=")
      headers = headers.merge("www-authenticate" => challenge)
    end
    [status, headers, body]
  else
    [404, {}, []]
  end
end

http = Rack::MockRequest.new(router)
raise unless http.post("/mcp", "CONTENT_TYPE" => "text/plain").status == 415
json = { "CONTENT_TYPE" => "application/json" }
missing = http.post("/mcp", json)
raise unless missing.status == 401
challenge = missing["www-authenticate"]
raise unless challenge.start_with?("Bearer ") && challenge.include?(%(scope="#{read_scope}"))
raise unless challenge.include?(%(resource_metadata="#{origin}#{metadata}"))

info = http.get(metadata)
doc = JSON.parse(info.body)
raise unless info.status == 200 && doc.fetch("resource") == resource
raise unless doc.fetch("authorization_servers") == [issuer]
raise unless doc.fetch("scopes_supported") == [read_scope]
raise unless doc.fetch("bearer_methods_supported") == ["header"]

post_to_mcp = lambda do |audience, grant|
  token = generator.generate_access_token(
    client: client, resource: audience, scope: oauth::Scope.parse(grant)
  )
  http.post("/mcp", json.merge("HTTP_AUTHORIZATION" => "Bearer #{token.expose}"))
end
other = post_to_mcp.call(origin, read_scope)
raise unless other.status == 401 && other["www-authenticate"].include?("invalid_token")
denied = post_to_mcp.call(resource, "notes:write")
raise unless denied.status == 403 && denied["www-authenticate"].include?("insufficient_scope")
raise unless denied["www-authenticate"].include?(%(scope="#{read_scope}"))
ok = post_to_mcp.call(resource, read_scope)
raise unless ok.status == 204 && calls == ["worker"]
puts [missing, info, other, denied, ok].map(&:status).join(" ")
```

The new line is `401 200 401 403 204`. An anonymous POST gets a
`401` challenge. The metadata URL it advertises returns `200`.
A token for the origin alone gets `401`. With the full audience,
`notes:write` gets `403` and `notes:read` reaches the test handler once.

The handler returns `204` before any MCP messages are processed. In a
real service, pass the verified identity to your MCP implementation,
authorize each tool and record, and protect any other MCP methods you
expose. Keep the token at this resource. On the client side, [verify
the advertised metadata](https://www.udibo.com/docs/identity/mcp-oauth-discovery#check-the-challenge-and-metadata-without-credentials)
before requesting a token.

## Check roles within an organization

Take the organization ID from the record the user wants to change.
Read claims only from a verified token or a trusted application lookup.
Require the OAuth scope on the resource server before enforcing these grants.

```ruby
require "udibo/oauth2"

def authorize_edit(token, organization_id)
  grants = Udibo::OAuth2::Authorization.from_claims(token.claims, scope: token.scope)
  grants.require!(organization: { id: organization_id }, org_roles: ["editor"],
                  permissions: ["notes:edit"])
end

token = Data.define(:claims, :scope).new(
  { "org_id" => "north", "org_roles" => ["editor"], "permissions" => ["notes:edit"] },
  Udibo::OAuth2::Scope.parse("notes:write")
)
authorize_edit(token, "north")
```

A missing organization, role or permission yields `insufficient_permissions`.
A missing OAuth scope yields `insufficient_scope`. Rails accepts the same
organization, role and permission keywords on `require_oauth2` with a
`claims:` callable that reads the verified token.

## Bound the revocation delay for opaque tokens

By default the reader asks the issuer about each token on every request.
Keep that default for immediate revocation checks. For an API that can
tolerate a short delay, set a limit in milliseconds and cap the number
of entries per worker. A cached answer can remain active after revocation
until the earlier of the configured limit and the token expiry.

```ruby
require "udibo/oauth2"

model = Data.define(:id)
def notes_reader(secret, lookup)
  Udibo::OAuth2::IntrospectionTokenReader.new(
    introspection_endpoint: "https://issuer.example/introspect",
    client_id: "notes-api", client_secret: secret, get_client: lookup,
    cache_ttl_ms: 2_000, cache_max_entries: 500
  )
end

reader = notes_reader(Udibo::OAuth2::Secret.new("example"), ->(claims) { model.new(claims.fetch("client_id")) })
raise unless reader.is_a?(Udibo::OAuth2::IntrospectionTokenReader)
```

Share a reader only within one issuer, credential and resource policy.
The reader stores active answers in memory and invokes the client and
user mappers on every lookup. Budget for the parsed claims in each
worker, including nested values. The maximum lifetime is five minutes.
