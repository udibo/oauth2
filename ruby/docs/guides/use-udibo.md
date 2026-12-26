# Use Udibo with a Ruby app

Udibo can manage sign-in and organization membership while your Ruby app
decides which operations require a permission.
[Register a web application in your tenant](https://www.udibo.com/docs/identity/get-started#1-register-the-application)
with the exact callback URL `https://app.example/callback`.
Store the issued client secret in your deployment's secret manager.

## Sign in

Give each browser session a separate server-side client. Keep that client
through the callback so it can consume the original state and PKCE verifier.
Configure the tenant origin from your deployment, never a query parameter.

Run `bundle init` and `bundle add udibo-oauth2-testing` in an empty folder. Save this as `permissions.rb`.

<!-- sample: sign-in -->
```ruby
require "udibo/oauth2"

def sign_in_client(issuer:, client_id:, client_secret:, transport: nil)
  Udibo::OAuth2::DirectClient.new(
    auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
    refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
    issuer: issuer, client_id: client_id, client_secret: client_secret,
    redirect_uri: "https://app.example/callback", transport: transport
  )
end
```

Wrap the secret with `Udibo::OAuth2::Secret.new`. Redirect the browser to
`client.authorize(scope: "openid")`. Pass the full callback URL, built from
the configured public origin and the original query, to `client.callback`.
Keep the returned token set on the server. For browser apps that need
session cookies and a proxy, see [Add sign-in](add-sign-in.md).

## Check the organization before writing

The server should derive the organization from the record being changed.
Ask the tenant each time you need a fresh decision. If the request fails,
leave the record unchanged.

Append this block to `permissions.rb` and run `bundle exec ruby permissions.rb` again.

<!-- sample: check-permissions -->
```ruby
require "udibo/oauth2"

def can_write_posts?(issuer:, access_token:, organization_id:,
                     transport: Udibo::OAuth2::NetHttpTransport.new)
  answer = Udibo::OAuth2.check_permissions(
    endpoint: "#{issuer}/api/check", access_token: access_token,
    permissions: "posts:write", transport: transport,
    resource: { "type" => "organization", "id" => organization_id }
  )
  answer.fetch("results").fetch("posts:write")
end
```

The helper validates the subject, resource and boolean result before
returning. An upstream error raises `Udibo::OAuth2::Error`. Catch it at
the application boundary without exposing provider details.

## Test the integration offline

This example uses the hosted service test double. It exercises discovery,
a real code exchange, ID token verification and a permission decision.
The two methods above are in scope.

Append this block to `permissions.rb` and run `bundle exec ruby permissions.rb` again.

```ruby
require "udibo/oauth2/testing"

issuer = "https://tenant.example"
tenant = Udibo::OAuth2::Testing::FakeTenant.new(issuer: issuer)
secret = Udibo::OAuth2::Secret.new(SecureRandom.hex(32))
tenant.add_client(id: "web", secret: secret, redirect_uris: ["https://app.example/callback"])
user = tenant.add_user
team = tenant.add_organization(slug: "editors")
tenant.add_member(team, user, permissions: ["posts:write"])
tenant.sign_in_as(user, organization: team)
client = sign_in_client(issuer: issuer, client_id: "web", client_secret: secret, transport: tenant)
start = Udibo::OAuth2::Request.new(method: "GET", url: client.authorize(scope: "openid"))
tokens = client.callback(tenant.call(start).header("location"))
check = { issuer: issuer, access_token: tokens.fetch("access_token"),
          organization_id: team, transport: tenant }
raise unless can_write_posts?(**check)
tenant.remove_member(team, user)
raise if can_write_posts?(**check)
```
