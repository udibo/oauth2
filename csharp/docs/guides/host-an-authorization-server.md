# Host an authorization server for your app

Run the [development issuer](../../examples/app-with-own-auth/Program.cs)
to see a worker request an access token and call a protected endpoint.
The registration grants only client credentials. The example uses opaque
tokens and reads them from the issuing store.

For a deployed app create an `AuthorizationServer` with typed client and
user records. Use a stable, unique string as the user's subject. Configure
only the grants the app needs. Register the server with
`AddUdiboOAuth2AuthorizationServer` and map the endpoints with
`MapUdiboOAuth2AuthorizationServer`. Keep the published issuer and endpoint
URLs consistent with the route group, including any external proxy prefix.

For browser login register the exact redirect URI and enable PKCE.
Authenticate the user before collecting consent. Scope requested by a
client is an upper bound. Reject a consent decision that adds permissions.

```csharp
var requested = Scope.Parse("openid posts:read");
var approved = Scope.Parse("openid");
if (!requested.Contains(approved)) throw new InvalidOperationException();
```

Before issuing signed tokens, persist the signing keys outside the
application image. Publish the next public key before switching signers.
Keep the previous public key available until outstanding tokens and clock
skew have elapsed. Use transactional storage and run the [contract
suite](testing.md) against the production driver. If you'd prefer to delegate
account recovery and key operations, [connect to Udibo](use-udibo.md).
