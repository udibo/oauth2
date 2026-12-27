# Run a local identity provider

Use the development provider to connect an application before its real
issuer is available. In an empty folder, run `bundle init` and
`bundle add udibo-oauth2-testing puma`. Start
it with `bundle exec udibo-oauth2 idp dev --port 9000`.
The listener binds to loopback. Keep it there. The example data is public
and consent is automatic.

Configure the development client to match the default registration. HTTP
and private addresses each require an explicit development setting.

Save the client in the same folder as `provider.rb` and run `bundle exec ruby provider.rb` in a second terminal. This script constructs the client and exits. Your app must listen on port 3000 to receive the callback.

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
Use S256 PKCE for every client. Public clients need PKCE even with
`"requirePKCE": false`. Under that setting, only a confidential client can
[omit the challenge](https://github.com/udibo/oauth2/blob/main/docs/upgrades/authorization-code.md).
It must request and receive `openid`, send a fresh nonce, authenticate at
redemption and verify the nonce in the signed ID token before using any tokens.

Keep both development settings out of deployed configuration.

When you [connect your deployed issuer](adopt-with-your-current-provider.md),
register the deployed callback and use the issuer URL from that registration.
Verify that the deployed client rejects a callback from the local flow.
