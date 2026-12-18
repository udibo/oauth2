# Mount an OAuth2 server in Rails

Use `mount_oauth2` to route requests to a Ruby authorization server.
Configure the public origin independently of request headers. Preserve
the original Host at the reverse proxy, even when TLS ends there.

If you need to accept tokens in a controller, use
[the Rails action filter](protect-an-api.md#a-rails-action).
To sign users in through another issuer,
[test a server-side PKCE flow](add-sign-in.md#test-authorization-code-flow-with-pkce-in-ruby).

## Exercise the Rails route without a listener

In a new directory with Ruby 3.4 or later, run `bundle init`. Then
run `bundle add udibo-oauth2-rails udibo-oauth2-testing` and
`bundle add actionpack railties --version "~> 8.1.0"`.
Save the following code as `routes.rb` and run `bundle exec ruby routes.rb`.

```ruby
require "json"
require "rack/mock"
require "udibo/oauth2/rails"
require "udibo/oauth2/testing"

origin = "https://issuer.example"
issuer = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new(issuer: origin)
routes = ActionDispatch::Routing::RouteSet.new
routes.draw do
  extend Udibo::OAuth2::Rails::Routes
  mount_oauth2 issuer.server, at: "/", as: :issuer, origin: origin
end

client = Rack::MockRequest.new(routes)
path = "/.well-known/oauth-authorization-server"
response = client.get(path, "HTTP_HOST" => "issuer.example")
raise unless response.status == 200
metadata = JSON.parse(response.body)
raise unless metadata.fetch("issuer") == origin
raise unless metadata.fetch("token_endpoint") == "#{origin}/token"
different_host = client.get(path, "HTTP_HOST" => "app.example")
raise unless different_host.status == 400
puts [response.status, different_host.status].join(" ")
```

Expect `200 400`. The first request checks discovery through Rails,
including the token URL. The second sends the same request with a
different host. The issuer mount rejects it before dispatch.

## Apply the mount to your application

This test uses an isolated [Rails route set](https://guides.rubyonrails.org/routing.html)
and explicitly extends the mapper. In a Rails app, the Railtie installs
the helper when the integration loads. Configure the issuer with
[persistent stores and your sign-in decision](host-an-authorization-server.md).
Pass that handler in place of `issuer.server`.

The sample mounts at the root of a dedicated issuer. Rails evaluates
routes in order. Keep other application routes ahead of a root mount
if they share the origin. Test each endpoint at the public URL the
client discovers.

| Symptom | First check |
| --- | --- |
| 400 on discovery | Compare Host and port with `origin`. Forwarding headers cannot supply the public origin. |
| 404 on discovery | Check the mount path and whether another Rails route matched first. |
| The document advertises an internal token URL | Set the issuer to the external HTTPS URL and compare it with the configured origin. |

The test does not create a user session. For an application that
handles sign-in and consent, see the
[Rails example](../../examples/app-with-own-auth/README.md).
