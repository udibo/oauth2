# Protect an API

Build one resource server for the API and share it across request threads.
Its reader must return a token trusted for this resource or nil. If the
reader validates signed tokens, pin the issuer, audience, algorithm and
trusted key source. If it reads opaque credentials, look them up by digest.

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
