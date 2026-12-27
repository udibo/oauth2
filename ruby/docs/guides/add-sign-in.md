# Add sign-in

For a browser application, keep tokens in a backend-for-frontend (BFF).
Register the exact HTTPS callback URL with the issuer. Use a confidential
client when your server can protect the secret. This configuration uses
a public client with PKCE and an isolated session store.

In an empty folder run `bundle init` and `bundle add udibo-oauth2`.
Save this as `browser.rb` and run `bundle exec ruby browser.rb`. The next two client examples can each replace this file.

```ruby
require "json"
require "udibo/oauth2"

app = Udibo::OAuth2::Bff.new(
  origin: "https://app.example", issuer: "https://issuer.example",
  client_id: "notes", scope: "openid offline_access notes:read",
  api_upstream: "https://api.example"
)
request = Udibo::OAuth2::Request.new(method: "GET", url: "https://app.example/auth/session")
raise if JSON.parse(app.call(request).body).fetch("isAuthenticated")
```

1. Navigate to `/auth/login`. A local `return_to` can preserve the starting page.
2. The issuer redirects to `https://app.example/auth/callback`. The backend
   verifies the response and sets the session cookie.
3. Send a nonempty `X-CSRF` header on session reads, logout and **every**
   proxied request, including GET. The default API prefix is `/api`.
4. POST to `/auth/logout`. Clear application state even if the provider
   cannot complete its own logout.

Use a shared session store for multiple workers. Keep each cookie secret
private and separate from the OAuth client secret. The [external app](../../examples/app-with-external-auth/README.md)
shows the browser code.

Already have an issuer? [Keep your current provider](adopt-with-your-current-provider.md)
and check its PKCE support. If you change the callback URL, register both
exact URLs until pending requests to the old one have finished or expired.

## Try Rails routing on loopback

Use one process and in-memory sessions for this test. Start in an empty
directory. For the [local provider](../../../python/docs/guides/run-a-local-identity-provider.md),
use Python 3.11 or later in a fresh virtual environment and run
`python -m pip install udibo-oauth2`. Save this as `idp.json`.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "consent": "auto",
  "scopesSupported": [
    "openid",
    "profile",
    "email",
    "orders:read"
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": [
        "http://127.0.0.1:3100/auth/callback"
      ],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com"
      }
    }
  ]
}
```

Run `udibo-oauth2 idp dev --config idp.json`. Keep both terminals open while
you test. In a second terminal, use the same directory.

With Ruby 3.4 and Bundler, run `bundle init` and
`bundle add udibo-oauth2 railties rackup puma`. Save this as `config.ru`.
Use Rails routing with the Rack adapter. The transport permits local
addresses, while the BFF permits plain HTTP. Keep both settings local.
Here **Orders** checks who is signed in by calling the provider's protected
UserInfo API. Only that API path is exposed through the proxy.

```ruby
require "action_dispatch"
require "udibo/oauth2"

oauth = Udibo::OAuth2
origin = "http://127.0.0.1:3100"
issuer = "http://127.0.0.1:9000"
local = { allow_insecure_endpoints: true, transport: oauth::NetHttpTransport.new(allow_private_network: true) }
bff = oauth::Bff.new(origin: origin, issuer: issuer, client_id: "web-app",
                     client_secret: oauth::Secret.new("dev-secret"), secure: false,
                     api_upstream: issuer, scope: "openid profile orders:read", **local)
page = <<~HTML
  <a href="/auth/login">Sign in</a>
  <button id="orders">Orders</button> <button id="logout">Sign out</button>
  <output></output>
  <script>
    const headers = {"X-CSRF": "1"};
    document.querySelector("#orders").onclick = async () => {
      const r = await fetch("/api/userinfo", {headers});
      document.querySelector("output").textContent = r.status + " " + await r.text();
    };
    document.querySelector("#logout").onclick = async () => {
      const r = await fetch("/auth/logout", {method: "POST", headers});
      if (r.ok) location.replace("/");
    };
  </script>
HTML
routes = ActionDispatch::Routing::RouteSet.new
routes.draw do
  get "/", to: ->(_env) { [200, { "content-type" => "text/html" }, [page]] }
  handle = lambda { |env|
    oauth::Rack.response(bff.call(oauth::Rack.request(env, origin: origin)))
  }
  match "/auth/*path", via: [:get, :post], to: handle
  get "/api/userinfo", to: handle
end
run routes if respond_to?(:run, true)
```

Run `bundle exec rackup -s puma -o 127.0.0.1 -p 3100`. Rack supplies
`run` when it loads the file.

Open <http://127.0.0.1:3100/> and choose **Sign in**. Use
`alice@example.com` and `password`. **Orders** should show 200 and
`user-alice`. Choose **Sign out**, then **Orders** again and expect 401.
This ends the app session. The provider can still remember the user.
Use the demo credentials and HTTP settings only on loopback.

## A server-side client

For an application managing callbacks itself, create one DirectClient per
user session. The following fixed endpoint keeps this demonstration offline.
With discovery, omit the endpoints option and supply your issuer.

```ruby
require "uri"
require "udibo/oauth2"

tokens = Udibo::OAuth2::MemoryTokenStorage.new
refresh_tokens = Udibo::OAuth2::MemoryRefreshTokenStorage.new
client = Udibo::OAuth2::DirectClient.new(
  auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
  token_storage: tokens, refresh_token_storage: refresh_tokens,
  issuer: "https://issuer.example", client_id: "notes",
  redirect_uri: "https://app.example/return",
  endpoints: { "authorization" => "https://issuer.example/authorize" }
)
target = URI.parse(client.authorize(scope: "openid"))
raise unless URI.decode_www_form(target.query).to_h.fetch("code_challenge_method") == "S256"
```

Save the client on the server before redirecting. Complete the exchange
with `client.callback` using the original query. See [Use Udibo](use-udibo.md)
for a complete offline round trip.

Each client owns one session. Choose storage per user, issuer and client ID.
The memory stores above last until the process exits. To resume a Bearer
session, wait for the previous client to stop. Pass the same `tokens` and
`refresh_tokens` stores to the next client or restore their contents
**before** calling `DirectClient.new`. Omitting `token_storage` creates a
fresh memory store each time.

The constructor reads `token_storage` for a `TokenBundle` and
`refresh_token_storage` for a `Secret`. Both implement `get`, `set` and
`clear`. If you populate them later, the client misses the saved refresh
token and any ID token it could have sent as a hint during logout.

Use `TokenBundle#stored` only inside an encrypted storage boundary and
`TokenBundle.restore` when reading it back. Never log the stored hash.
A new client cannot resume a DPoP session without the original proof key.

Use `client.session` for a UI snapshot. A renewable session with no usable
access token reports zero seconds remaining. Call `client.renew_session`
to attempt renewal. For a foreground action, `client.refresh` raises on
failure. A rejected refresh grant clears the session. A temporary network
failure leaves the credentials available for another attempt.

For sign-out, call `client.logout(return_to: registered_uri)` from a
CSRF-protected POST handler. Pass a configured URI, never a query parameter.
The client clears local state and tries to revoke the refresh token. If
it returns a Secret, unwrap it directly into the browser redirect. The URL
can contain an ID token hint. A nil result means no redirect is needed.

## Control forwarded request headers

The proxy starts with `Bff::DEFAULT_PROXY_FORWARD_HEADERS`. To allow
another field, pass `forward_headers:` with the default list plus the
new name. Only allow fields the upstream should receive from an
untrusted browser. The BFF strips browser credentials, hop-by-hop fields
and its CSRF signal even if they appear in the list.

## Access an existing BFF from Ruby

Use one BFF client per user. Pass a wrapped Cookie header only for
the configured application origin. A BFF client sends the CSRF header,
keeps session cookie changes and refuses requests to other origins.

```ruby
require "uri"
require "udibo/oauth2"

client = Udibo::OAuth2::BffClient.new(origin: "https://app.example")
url = client.login(return_to: "/account")
raise unless URI.parse(url).path == "/auth/login"
```

Send the browser to the login URL. On a later request, give a fresh
client the trusted request's wrapped header with the `cookie:` keyword.
Read `client.session` to render the signed-in view. For API calls use
`client.request` with an absolute URL on the configured origin. After a
logout POST, expose the returned redirect only at the navigation boundary.

## Test authorization code flow with PKCE in Ruby

`udibo-oauth2` supports the authorization code flow with PKCE on
both sides. The server-side `DirectClient` stores a verifier and
sends its [S256 challenge](https://www.rfc-editor.org/rfc/rfc7636#section-4.2)
to the issuer. `AuthorizationServer` checks the verifier at the
token endpoint. Keep pending requests separate for each browser session.

This example uses the in-memory issuer from `udibo-oauth2-testing`.
It registers a public client and simulates a user who has already
signed in and approved the request. The approval callback is for
this local test only.

In an empty directory with Ruby 3.4 or later, run `bundle init` and
`bundle add udibo-oauth2-testing`.
Save this as `pkce.rb` and run `bundle exec ruby pkce.rb`.

```ruby
require "udibo/oauth2/testing"

oauth = Udibo::OAuth2
origin = "https://issuer.example"
redirect = "https://app.example/callback"
user = Data.define(:id).new("demo")
registration = Data.define(
  :id, :grant_types, :token_endpoint_auth_method, :redirect_uris,
  :post_logout_redirect_uris, :id_token_signed_response_alg,
  :access_token_format, :dpop_bound_access_tokens
).new("notes", ["authorization_code"], "none", [redirect], [], nil, "opaque", false)

issuer = oauth::Testing::MemoryAuthorizationServer.new(
  issuer: origin, require_pkce: true,
  users: [{ user: user }], clients: [{ client: registration }],
  login: ->(_, _) { { "user" => user.id, "approve" => "requested" } }
)
pending = oauth::MemoryAuthRequestStorage.new
client = oauth::DirectClient.new(
  issuer: origin, client_id: registration.id, redirect_uri: redirect,
  auth_request_storage: pending,
  refresh_token_storage: oauth::MemoryRefreshTokenStorage.new,
  transport: issuer
)
target = client.authorize(scope: "notes:read")
params = URI.decode_www_form(URI.parse(target).query).to_h
raise unless params.fetch("code_challenge_method") == "S256"
raise if params.key?("code_verifier")
state = oauth::Secret.new(params.fetch("state"))
verifier = pending.get(state).fetch(:code_verifier)
raise unless oauth::Crypto.challenge(verifier) == params.fetch("code_challenge")

request = oauth::Request.new(method: "GET", url: target)
callback = issuer.call(request).header("location")
tokens = client.callback(callback)
raise unless tokens.fetch("token_type") == "Bearer"
raise unless pending.get(state).nil?
puts "S256 exchange complete"
```

Expect `S256 exchange complete`. The test checks that the challenge
matches the stored verifier, that the verifier stayed out of the
browser URL and that the callback consumed the pending state. It
prints no tokens, codes or verifier.

In an application, let the client manage the verifier. Send the
browser to `target`. At the registered callback, rebuild the URL
from the configured public origin, callback path and original query.
Use the client for the initiating session. A missing or already
consumed state calls for a new sign-in. Avoid logging either URL.

For the issuer side, [connect login and consent](host-an-authorization-server.md#enable-the-browser-flow)
and [check the Rails mount](rails.md). For OpenID Connect, configure
signing keys and request the `openid` scope.

## Test OpenID Connect (OIDC) login in Sinatra

Use `DirectClient` on the Sinatra server. Redirect the browser from
`GET /login` and send the original query from `GET /callback` to
`client.callback`. Request `openid`, require an ID token and identify
the account by its verified issuer and subject.

This test calls both Sinatra routes through Rack without starting a
listener. A local issuer simulates a signed-in user who declines access
in the first run and grants it in the second. Each run has one browser
and a separate public client with its own in-memory stores.

With Ruby 3.4 or later and Bundler, run `bundle init` in an empty
directory. Run `bundle add sinatra --version "4.2.2"` and
`bundle add udibo-oauth2-testing`. Save the code
as `sign_in.rb` and run `bundle exec ruby sign_in.rb`.

```ruby
require "json"
require "rack/mock"
require "sinatra/base"
require "udibo/oauth2/testing"

oauth = Udibo::OAuth2
origin = "https://issuer.example"
host = "https://app.example"
callback = "#{host}/callback"
user = Data.define(:id).new("alex")
registration = Data.define(
  :id, :grant_types, :token_endpoint_auth_method, :redirect_uris,
  :post_logout_redirect_uris, :id_token_signed_response_alg,
  :access_token_format, :dpop_bound_access_tokens
).new("notes", ["authorization_code"], "none", [callback], [], nil, "opaque", false)

[nil, "requested"].each do |approval|
  issuer = oauth::Testing::MemoryAuthorizationServer.new(
    issuer: origin, require_oidc: true, require_pkce: true,
    signing_keys: [oauth::SigningKey.generate],
    users: [{ user: user }], clients: [{ client: registration }],
    login: ->(_, _) { { "user" => user.id, "approve" => approval } }
  )
  client = oauth::DirectClient.new(
    issuer: origin, client_id: registration.id, redirect_uri: callback,
    auth_request_storage: oauth::MemoryAuthRequestStorage.new,
    refresh_token_storage: oauth::MemoryRefreshTokenStorage.new,
    transport: issuer
  )

  app = Class.new(Sinatra::Base) do
    set :environment, :test
    set :host_authorization, permitted_hosts: ["app.example"]

    get("/login") { redirect client.authorize(scope: "openid"), 302 }

    get "/callback" do
      tokens = client.callback("#{callback}?#{request().query_string}")
      halt 401 unless tokens["id_token"]

      claims = client.user
      content_type :json
      JSON.generate(issuer: claims.fetch("iss"), subject: claims.fetch("sub"))
    rescue Udibo::OAuth2::Error => error
      raise unless error.code == "access_denied"

      halt 403, "Sign-in cancelled"
    end
  end

  browser = Rack::MockRequest.new(app)
  login = browser.get("#{host}/login", "HTTP_HOST" => "app.example")
  raise unless login.status == 302
  consent = issuer.call(oauth::Request.new(method: "GET", url: login["location"]))
  raise unless consent.status == 302
  result = browser.get(consent.header("location"), "HTTP_HOST" => "app.example")
  if approval
    raise unless result.status == 200
    raise unless JSON.parse(result.body) == { "issuer" => origin, "subject" => user.id }
  else
    raise unless result.status == 403 && result.body == "Sign-in cancelled"
    raise if client.user
  end
  puts result.status
end
```

Expect `403` and then `200` on separate lines. The first callback
reports cancellation. The second checks that the ID token identifies
`alex` at `https://issuer.example`. Only the test prints the statuses.

For a real application, register the exact callback with your issuer.
Use a configured public origin and keep each browser’s pending requests
and tokens separate on the server. The test returns the verified identity
as JSON. Create your own application session only after mapping the
account and completing any additional checks.
