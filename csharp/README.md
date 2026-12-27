# Udibo.OAuth2 for .NET 10

[Protect an API](docs/guides/protect-an-api.md) with a resource server and a
trusted token reader, or [add sign-in](docs/guides/add-sign-in.md) to a
browser application. For a hosted issuer, follow the
[Udibo guide](docs/guides/use-udibo.md). To connect your own stores and
policies, see [host an authorization server](docs/guides/host-an-authorization-server.md).

Install with `dotnet add package Udibo.OAuth2` from
[NuGet](https://www.nuget.org/packages/Udibo.OAuth2). The
[NuGet quickstart](docs/quickstart.md#start-with-nuget) checks discovery
and an anonymous request. Expect `200 401`. To see a challenge, a refusal
for insufficient scope and a successful request using a signed token,
[run the repository example](docs/quickstart.md#run-the-repository-example).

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

To test HTTP routing, [mount the issuer in ASP.NET Core](docs/guides/host-an-authorization-server.md#check-aspnet-core-routes).
For a server-side client, [try an authorization code exchange with PKCE](docs/guides/add-sign-in.md#test-server-side-pkce).
[Compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

## Require a scope

Append this check to the same file.

The following example checks the unauthenticated path with an empty test
store. In an application, configure a reader for the expected issuer and
audience, then use the authenticated context inside the protected endpoint.

```csharp
var issuer = new MemoryAuthorizationServer<IClient, IUser>(new());
var api = new ResourceServer<IClient, IUser>(issuer.Tokens);
using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example/notes");
try
{
    await api.AuthenticateAsync(request, new() { Scope = Scope.Parse("notes:read") });
    throw new InvalidOperationException("Expected an authentication challenge.");
}
catch (OAuth2Exception error)
{
    using var response = api.CreateErrorResponse(error);
    if (response.StatusCode != System.Net.HttpStatusCode.Unauthorized) throw;
}
```

## Packages

| Package | Purpose |
| --- | --- |
| Udibo.OAuth2 | Resource server, client, BFF and authorization server |
| Udibo.OAuth2.AspNetCore | Authentication scheme, policies, routing and dependency injection |
| Udibo.OAuth2.Identity | Accounts, MFA, passkeys and external providers |
| Udibo.OAuth2.Testing | In-process issuers, clocks, stores and reusable contract suites |
| Udibo.OAuth2.Cli | Local identity provider and signing key commands |

See the [guide index](docs/index.md), [examples](examples/),
[export map](EXPORTS.md), [suite inventory](VECTORS.md) and
[port tracker](https://github.com/udibo/oauth2/issues/691).
