# Udibo OAuth2 Rails

Mount core handlers and protect controller actions. Install Action Pack and Railties in the host application. Configure a trusted origin when mounting a route.

Ruby 3.4 or later is required. Keep all Udibo OAuth2 gems on the same version.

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

Read the [Rails issuer guide](https://github.com/udibo/oauth2/blob/main/ruby/docs/guides/rails.md)
or [protect an API](https://www.udibo.com/docs/oauth2/ruby/guides/protect-an-api).
If you are choosing where to host sign-in,
[compare the operating responsibilities](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
