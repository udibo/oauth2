# Udibo.OAuth2

Protect an HTTP API with ResourceServer and a trusted token reader. Use DirectClient for authorization code with PKCE, device sign-in or machine requests. Configure the exact issuer, scope and audience before accepting credentials. For browser applications use a server-side session and the BFF routes.

Targets .NET 10. Use matching Udibo.OAuth2 package versions.

[Protect an API](https://www.udibo.com/docs/oauth2/csharp/guides/protect-an-api) | [Examples](https://github.com/udibo/oauth2/tree/main/csharp/examples)

Before updating, follow the [0.x upgrade steps for C#](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Check an OpenID Connect issuer in C#

Use `Udibo.OAuth2.Testing` to try discovery without a listener or an
account. This example gives the in-memory issuer a temporary signing key.
It checks both the issuer and the URL clients use to fetch its public keys.

With the .NET 10 SDK, create a test project.

```sh
dotnet new web -n IssuerCheck --framework net10.0
cd IssuerCheck
dotnet add package Udibo.OAuth2.Testing
```

Replace `Program.cs` with the following code. Run
`dotnet run --no-launch-profile` and expect `https://issuer.example/jwks`.

```csharp
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;

var origin = new Uri("https://issuer.example");
var provider = new MemoryAuthorizationServer<IClient, IUser>(new()
{
    Issuer = origin,
    SigningKeys = new([SigningKey.Generate()])
});
using var http = provider.CreateHttpClient();
using var discovery = await http.GetAsync("/.well-known/openid-configuration");
discovery.EnsureSuccessStatusCode();
using var document = System.Text.Json.JsonDocument.Parse(
    await discovery.Content.ReadAsStringAsync());
var metadata = document.RootElement;
var keys = metadata.GetProperty("jwks_uri").GetString();
if (metadata.GetProperty("issuer").GetString() != origin.OriginalString ||
    keys != "https://issuer.example/jwks")
    throw new InvalidOperationException("Unexpected discovery metadata.");
Console.WriteLine(keys);
```

[Set up an ASP.NET Core issuer](https://github.com/udibo/oauth2/blob/main/csharp/docs/guides/host-an-authorization-server.md#check-aspnet-core-routes)
or [test server-side PKCE](https://github.com/udibo/oauth2/blob/main/csharp/docs/guides/add-sign-in.md#test-server-side-pkce).
[Compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
