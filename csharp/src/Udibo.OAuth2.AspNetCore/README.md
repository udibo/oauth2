# Udibo.OAuth2.AspNetCore

Register the Udibo OAuth2 authentication scheme with AddUdiboOAuth2ResourceServer. Use RequireScope and RequirePermission on named policies. Apply the policy to each protected endpoint. The same package provides minimal API mappings for browser backends and authorization servers.

Targets .NET 10. Use matching Udibo.OAuth2 package versions.

[Protect an ASP.NET Core API](https://www.udibo.com/docs/oauth2/csharp/guides/protect-an-api) | [Examples](https://github.com/udibo/oauth2/tree/main/csharp/examples)

To host an OAuth 2.0 authorization server, register a server with
`AddUdiboOAuth2AuthorizationServer` and map the endpoints with
`MapUdiboOAuth2AuthorizationServer`. [Check discovery and the token route
on Kestrel](https://github.com/udibo/oauth2/blob/main/csharp/docs/guides/host-an-authorization-server.md#check-aspnet-core-routes).
For a browser backend, [test the client's PKCE exchange](https://github.com/udibo/oauth2/blob/main/csharp/docs/guides/add-sign-in.md#test-server-side-pkce).

## Check which scheme a scope policy uses

If your API accepts several authentication schemes, check the scheme
selected by `RequireScope` before attaching a policy to a route.

With the .NET 10 SDK, run these commands in an empty directory.

```sh
dotnet new web --framework net10.0
dotnet add package Udibo.OAuth2.AspNetCore --version 0.1.0
```

Replace `Program.cs` and run `dotnet run --no-launch-profile`.

```csharp
var builder = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder();
Udibo.OAuth2.AspNetCore.ResourceAuthentication.RequireScope(
    builder, Udibo.OAuth2.Scope.Parse("orders:read"), "OrdersApi");
var policy = builder.Build();
if (policy.AuthenticationSchemes.Single() != "OrdersApi")
    throw new InvalidOperationException("Unexpected authentication scheme.");
Console.WriteLine(policy.AuthenticationSchemes.Single());
```

Expect `OrdersApi`. Register your resource server under the same name
with `AddUdiboOAuth2ResourceServer`. This checks the policy configuration.
To test a bearer token, send a request to the protected endpoint.

[Compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
