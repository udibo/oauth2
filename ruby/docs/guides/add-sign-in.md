# Add sign-in

For a browser application, keep tokens in a backend-for-frontend (BFF).
Register the exact HTTPS callback URL with the issuer. Use a confidential
client when your server can protect the secret. This configuration uses
a public client with PKCE and an isolated session store.

```ruby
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

## A server-side client

For an application managing callbacks itself, create one DirectClient per
user session. The following fixed endpoint keeps this demonstration offline.
With discovery, omit the endpoints option and supply your issuer.

```ruby
require "udibo/oauth2"

client = Udibo::OAuth2::DirectClient.new(
  auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
  refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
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
session, provide the same three adapters to a new client once the previous
one has stopped. The optional `token_storage` holds a `TokenBundle` and the
separate `refresh_token_storage` holds a `Secret`. Each implements `get`,
`set` and `clear`. Use `TokenBundle#stored` only inside an encrypted storage
boundary and `TokenBundle.restore` when reading it back. Never log the
stored hash. A new client cannot resume a DPoP session without the original
proof key.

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
