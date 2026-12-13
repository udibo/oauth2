# Protect an API

Use the [API example](../../examples/api-service/Program.cs) when your issuer
signs access tokens. Set the exact issuer, expected API audience and public
key URL from trusted configuration. Set the client and user mappings to
return your own records. A client-credentials grant can have no human
subject. Keep service principals distinct from user accounts.

Register the authentication scheme once, then give each route a policy.
This example constructs the policy in a minimal API project.

```csharp
var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
services.AddAuthorizationBuilder().AddPolicy("publish", policy =>
    policy.RequireScope(Scope.Parse("posts:write")).RequirePermission("publish"));
```

Apply `RequireAuthorization("publish")` to the route. The scheme returns
a Bearer challenge on authentication failure. Keep the DPoP binding check
enabled. If TLS terminates before the application, restrict forwarded
headers to trusted proxies so the proof target matches the public URI.

For opaque credentials use an introspection reader with a confidential
registration. Bound the cache lifetime by how long the application can
tolerate delayed revocation. Never retry a rejected signed JWT as opaque.
The [stock JWT handler example](../../examples/jwt-bearer/Program.cs) also
accepts the test issuer's ES256 bearer access tokens.
