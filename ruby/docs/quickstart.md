# Quickstart

Start with a protected endpoint. The API receives an opaque bearer credential
and needs a trusted reader that can map it to a token. This exercise uses
a disposable reader from the testing gem. Run it with Ruby 3.4 or later
inside the development bundle.

```ruby
require "udibo/oauth2/testing"

oauth = Udibo::OAuth2
fixture = oauth::Testing::MemoryAuthorizationServer.new
services = fixture.services
client = services.fetch(:clients).add(Data.define(:id).new("reader"))
key = oauth::Secret.new(SecureRandom.hex(32))
scope = oauth::Scope.parse("notes:read")
services.fetch(:tokens).save(oauth::Token.new(
  client: client, access_token: key, scope: scope,
  access_token_expires_at: oauth::Clock.new.now + 300
))

api = oauth::ResourceServer.new(token_reader: services.fetch(:tokens))
request = oauth::Request.new(method: "GET", url: "https://api.example/notes",
                            headers: [["authorization", "Bearer #{key.expose}"]])
reply = api.protect(request, required_scope: scope) do |token|
  oauth::Response.new(status: 200, body: JSON.generate(client: token.client.id),
                      headers: [%w[content-type application/json], %w[cache-control no-store]])
end
raise unless reply.status == 200 && JSON.parse(reply.body)["client"] == "reader"
```

The explicit `expose` call constructs a wire header in this test. Avoid
logging the header, URL query or request body. In a Rack application
[convert the incoming request](guides/protect-an-api.md) directly.

Try removing the authorization header to get a 401 challenge. A valid
credential without the required scope gets 403. Add [browser sign-in](guides/add-sign-in.md)
when people need to grant access or [use Udibo](guides/use-udibo.md) to
delegate account management.
