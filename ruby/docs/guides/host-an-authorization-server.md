# Host an authorization server

Use this path when your application owns the accounts and decides which
clients may access its API. Start with the grants you need. A code flow
requires a login decision, registered redirects, a code store and atomic
exchange support. Refresh rotation needs its own store operations.

## Wire the services

This example enables only client credentials. It uses the memory services
for a local integration check. It deliberately has no registered clients.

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

## Enable the browser flow

Register exact callbacks. Authenticate the user, bind the pending request
to the initiating browser and require consent before returning a login
decision. Never derive the subject or approval from query fields. Provide
persistent signing keys to issue ID tokens. Keep old verification keys
available through the last token lifetime and discovery cache window.

The [Rails example](../../examples/app-with-own-auth/README.md) demonstrates
a one-client approval form. Before deployment replace memory state with
durable services, [run the contracts](testing.md) and review the
[extension points](../extension-points.md).
