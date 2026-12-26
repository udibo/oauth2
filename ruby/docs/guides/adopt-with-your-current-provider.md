# Keep your current provider

Start with a single registered client. Keep the issuer, client id,
callback URL and permitted scopes in deployment configuration. Check that
the provider supports authorization code with S256 PKCE. Use the issuer
exactly as advertised, including any path.

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](../../../docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

For API introspection, give `IntrospectionTokenReader` an HTTPS endpoint,
even on loopback. For a trusted provider on a private network, pass
`transport: Udibo::OAuth2::NetHttpTransport.new(allow_private_network: true)`
to the reader. Limit this to a fixed endpoint under your control and keep
certificate verification enabled.

In an empty folder run `bundle init` and `bundle add udibo-oauth2`.
Save this as `client.rb` and run `bundle exec ruby client.rb`.

```ruby
require "udibo/oauth2"

cache = Udibo::OAuth2::MemoryDiscoveryCache.new
build_client = lambda do
  Udibo::OAuth2::DirectClient.new(
    auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
    refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
    issuer: "https://accounts.example.org", client_id: "web",
    redirect_uri: "https://app.example.org/auth/callback", discovery_cache: cache
  )
end
raise if build_client.call.equal?(build_client.call)
```

Share discovery results across threads. Keep pending authorizations and
tokens separate per browser session. When replacing a callback, register
both exact URLs during the transition and let in-flight requests finish
on the original route. Keep the old route until the last outstanding
request expires.

For federation into an existing account system, use the
[external sign-in flow](social-sign-in.md). For a browser backend see
[Add sign-in](add-sign-in.md). Confirm issuer, audience, scope and token
format at the API before moving traffic.
