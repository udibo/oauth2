# Keep your current provider

Select one protected route and record its required audience and scopes.
Check the issuer string in discovery, including any path or trailing slash.
Choose a signed-token reader if the issuer documents JWT access tokens and
publishes keys. Otherwise use its introspection service. ID tokens belong
to the client and cannot substitute for API access tokens.

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](../../../docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

For a public client, register the callback before starting the code flow.
This configuration creates a client for one browser session.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block.

```csharp
var client = new DirectClient(new()
{
    Issuer = new("https://login.example"), ClientId = "blog",
    RedirectUri = new("https://app.example/auth/callback"), Scope = Scope.Parse("openid")
});
```

Keep each provider's issuer and pending transaction separate. Validate the
callback with `HandleAuthorizationCallbackAsync` and use the pair of issuer
and subject as the external account key. Compare results on a test route
before moving existing sessions. Test an expired token, a token for another
API and a login started with a different provider. [Use Udibo](use-udibo.md)
when you want hosted sign-in and permission checks.
