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

If you are replacing another .NET server, see
[Duende IdentityServer alternatives](https://www.udibo.com/docs/identity/compare/duende-identityserver-alternatives) or
[OpenIddict alternatives](https://www.udibo.com/docs/identity/compare/openiddict-alternatives).

## Check ASP.NET Core routes

Before connecting storage, verify that the URL clients discover matches
the route Kestrel serves. This test starts an OAuth 2.0 server on a free
loopback port. It uses the public HTTPS origin for metadata and the local
listener for requests. The fixture sets the token endpoint to `/token`
to match the route at the application root.

Create a .NET 10 Web project and install both packages.

```sh
dotnet new web -n RouteCheck --framework net10.0
cd RouteCheck
dotnet add package Udibo.OAuth2.Testing
dotnet add package Udibo.OAuth2.AspNetCore
```

Replace `Program.cs` with the following code. Put `using Udibo.OAuth2;`,
`using Udibo.OAuth2.AspNetCore;` and `using Udibo.OAuth2.Testing;` at the top.
Run `dotnet run --no-launch-profile`.

```csharp
var origin = new Uri("https://issuer.example");
var fixture = new MemoryAuthorizationServer<IClient, IUser>(new()
{
    Issuer = origin,
    DeviceCode = false,
    Endpoints = new()
    {
        Authorization = new(origin, "/authorize"),
        Token = new(origin, "/token"),
        Introspection = new(origin, "/introspect"),
        Revocation = new(origin, "/revoke")
    }
});
var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
builder.WebHost.UseKestrelCore().ConfigureKestrel(options =>
    options.Listen(System.Net.IPAddress.Loopback, 0));
builder.Services.AddRouting();
builder.Services.AddUdiboOAuth2AuthorizationServer(fixture.Server);
await using var app = builder.Build();
app.MapUdiboOAuth2AuthorizationServer<IClient, IUser>();
await app.StartAsync();
try
{
    using var transport = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false };
    using var client = new HttpClient(transport) { BaseAddress = new Uri(app.Urls.Single()) };
    using var discovery = await client.GetAsync("/.well-known/oauth-authorization-server");
    discovery.EnsureSuccessStatusCode();
    using var document = System.Text.Json.JsonDocument.Parse(
        await discovery.Content.ReadAsStringAsync());
    var token = document.RootElement.GetProperty("token_endpoint").GetString();
    if (token != "https://issuer.example/token")
        throw new InvalidOperationException("Unexpected token URL.");

    using var probe = await client.GetAsync(new Uri(token).AbsolutePath);
    if (probe.StatusCode != System.Net.HttpStatusCode.MethodNotAllowed)
        throw new InvalidOperationException("Unexpected token route.");
    Console.WriteLine($"{(int)discovery.StatusCode} {(int)probe.StatusCode}");
}
finally
{
    await app.StopAsync();
}
```

Expect `200 405`. Discovery returns the configured token URL. A GET to
its path reaches the POST-only endpoint, so the server rejects the method.
A 404 instead suggests a path mismatch. Check the prefix and route group
before changing the client's issuer URL.

## Issue a token in process

Try the token endpoint in process with the [guide types](../../examples/GuideAccounts.cs).
The worker has a generated secret and can use only the client credentials
grant. The request goes through the same handler as the ASP.NET Core route.

Use the [NuGet project](../quickstart.md#start-with-nuget). Copy the linked guide types
into `GuideAccounts.cs` with `using Udibo.OAuth2.Identity;` at the top and replace
`Program.cs` with this block.

```csharp
var secret = Secret.RandomToken();
var local = new MemoryAuthorizationServer<GuideWorker, GuideUser>(new()
{
    Issuer = new("https://issuer.example"),
    Clients = [(new("worker"), secret, null)],
    AuthorizationCode = false,
    RefreshToken = false,
    DeviceCode = false
});
using var request = new HttpRequestMessage(HttpMethod.Post, "https://issuer.example/token")
{
    Content = new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["grant_type"] = "client_credentials"
    })
};
var credentials = new BasicAuth("worker", secret);
request.Headers.Authorization = System.Net.Http.Headers.AuthenticationHeaderValue.Parse(
    credentials.Encode().Expose());
using var response = await local.Server.HandleTokenRequestAsync(request);
response.EnsureSuccessStatusCode();
```

Keep the credentials and response out of logs. The in-memory example loses
its state on restart. Replace it with durable client and token services
before deployment.

For browser login register the exact redirect URI and enable PKCE.
Authenticate the user before collecting consent. Scope requested by a
client is an upper bound. Reject a consent decision that adds permissions. Append this check to the worker’s `Program.cs`.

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

## Bind authorization codes to a DPoP key

When you set `ProofVerifier`, clients can send one `dpop_jkt` on the
authorization request (RFC 9449 §10). Use the unpadded base64url SHA-256
JWK thumbprint. Repeated or malformed values yield `invalid_request`.
Code stores must keep `DpopJkt` unchanged through save and lookup.
A bound code requires a proof from that key at exchange. A missing or
different key yields `invalid_grant`. Without a verifier the server ignores
the parameter.
Run `AuthorizationCodeContracts.Cases(create, includeDpop: true)` against each code store used with DPoP.
