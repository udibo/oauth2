# Udibo.OAuth2 for .NET 10

[Protect an API](docs/guides/protect-an-api.md) with a resource server and a
trusted token reader, or [add sign-in](docs/guides/add-sign-in.md) to a
browser application. For a hosted issuer, follow the
[Udibo guide](docs/guides/use-udibo.md). To connect your own stores and
policies, see [host an authorization server](docs/guides/host-an-authorization-server.md).

Install with `dotnet add package Udibo.OAuth2` from
[NuGet](https://www.nuget.org/packages/Udibo.OAuth2). The
[quickstart](docs/quickstart.md) runs the sample API locally. It
demonstrates a challenge, a refusal for insufficient scope and a successful
request using a signed token.

## Require a scope

The following example checks the unauthenticated path with an empty test
store. In an application, configure a reader for the expected issuer and
audience, then use the authenticated context inside the protected endpoint.

```csharp
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;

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
