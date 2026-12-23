# Quickstart

Protect a Ruby API with OAuth 2.0 and check which requests reach the
handler. In this exercise, `GET /notes` requires the `notes:read` scope.
The testing gem supplies an in-memory store for two opaque access tokens.
You can run the example without a server or account.

With Ruby 3.4 or later and Bundler, start in an empty directory. Run
`bundle init` and `bundle add udibo-oauth2-testing --version "~> 0.2.0"`.
The testing gem installs the matching core gem. Save the code as
`notes.rb` and run `bundle exec ruby notes.rb`.

```ruby
require "json"
require "securerandom"
require "udibo/oauth2/testing"

oauth = Udibo::OAuth2
services = oauth::Testing::MemoryAuthorizationServer.new.services
client = services.fetch(:clients).add(Data.define(:id).new("reader"))
tokens = services.fetch(:tokens)
save_token = lambda do |grant|
  key = oauth::Secret.new(SecureRandom.hex(32))
  tokens.save(oauth::Token.new(
    client: client, access_token: key, scope: oauth::Scope.parse(grant),
    access_token_expires_at: oauth::Clock.new.now + 300
  ))
  key
end

api = oauth::ResourceServer.new(token_reader: tokens)
required = oauth::Scope.parse("notes:read")
get_notes = lambda do |key|
  headers = key ? [["authorization", "Bearer #{key.expose}"]] : []
  request = oauth::Request.new(
    method: "GET", url: "https://api.example/notes", headers: headers
  )
  api.protect(request, required_scope: required) do |token|
    oauth::Response.new(
      status: 200, body: JSON.generate(client: token.client.id),
      headers: [%w[content-type application/json], %w[cache-control no-store]]
    )
  end
end

missing = get_notes.call(nil)
denied = get_notes.call(save_token.call("notes:write"))
allowed = get_notes.call(save_token.call("notes:read"))
raise unless missing.status == 401 && missing.header("www-authenticate")&.start_with?("Bearer ")
raise unless denied.status == 403 && denied.header("www-authenticate")&.include?("insufficient_scope")
raise unless allowed.status == 200
caller_id = JSON.parse(allowed.body).fetch("client")
raise unless caller_id == "reader"
puts [missing.status, denied.status, allowed.status, caller_id].join(" ")
```

Expect `401 403 200 reader`.

- Without a token, the API returns `401` with a Bearer challenge.
- A token with only `notes:write` gets `403`. Write access does not
  grant read access in this example.
- With `notes:read`, the handler returns `200` and the client ID `reader`.

The explicit `expose` call constructs a wire header in this test. Avoid
logging the header, URL query or request body. In a Rack application,
[convert the incoming request](guides/protect-an-api.md#a-rack-boundary)
and use a reader you trust for that API.

Add [browser sign-in](guides/add-sign-in.md) when people need to grant
access or [use Udibo](guides/use-udibo.md) to delegate account management.
