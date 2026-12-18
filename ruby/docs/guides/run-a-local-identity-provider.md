# Run a local identity provider

Use the development provider to connect an application before its real
issuer is available. Install the matching testing gem and Puma. Start
it with `bundle exec udibo-oauth2 idp dev --port 9000`.
The listener binds to loopback. Keep it there. The example data is public
and consent is automatic.

Configure the development client to match the default registration. HTTP
and private addresses each require an explicit development setting.

```ruby
require "udibo/oauth2"

client = Udibo::OAuth2::DirectClient.new(
  auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
  refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
  issuer: "http://127.0.0.1:9000", client_id: "app",
  redirect_uri: "http://127.0.0.1:3000/callback",
  allow_insecure_endpoints: true, allow_private_network: true
)
raise unless client.is_a?(Udibo::OAuth2::DirectClient)
```

Start the application on port 3000 and sign in as `alice@example.com`
using the disposable password `password`. The callback must use the exact
registered loopback address. Stop the process to discard its state.
For the complete self-contained flow see the [Rails example](../../examples/app-with-own-auth/README.md).
Keep both development settings out of deployed configuration.

When you [connect your deployed issuer](adopt-with-your-current-provider.md),
register the deployed callback and use the issuer URL from that registration.
Verify that the deployed client rejects a callback from the local flow.
