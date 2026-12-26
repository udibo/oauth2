# Protect an API

Use the [API example](../../examples/api-service/Program.cs) when your issuer
signs access tokens. Set the exact issuer, expected API audience and public
key URL from trusted configuration. Set the client and user mappings to
return your own records. A client-credentials grant can have no human
subject. Keep service principals distinct from user accounts.

Register the authentication scheme once, then give each route a policy.
In a .NET 10 minimal API project, run `dotnet add package Udibo.OAuth2.AspNetCore`.
Add `using Udibo.OAuth2;` and `using Udibo.OAuth2.AspNetCore;` at the top
of `Program.cs` before constructing the policy.

```csharp
var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
services.AddAuthorizationBuilder().AddPolicy("publish", policy =>
    policy.RequireScope(Scope.Parse("posts:write")).RequirePermission("publish"));
```

Apply `RequireAuthorization("publish")` to the route. The scheme returns
a Bearer challenge on authentication failure.

To accept DPoP-bound tokens, set `ResourceServerOptions.ProofVerifier` to a
`DpopVerifier` and `PublicOrigin` to the API's public origin. Give the
verifier an `IDpopReplayStore` that every instance shares, because
`MemoryDpopReplayStore` is per process. Without a verifier the API refuses
bound tokens. Leave `AcceptBoundTokensAsBearer` off, since turning it on lets
a stolen bound token be replayed. If TLS terminates before the application,
restrict forwarded headers to trusted proxies.

For opaque credentials use an introspection reader with a confidential
registration. Bound the cache lifetime by how long the application can
tolerate delayed revocation. Never retry a rejected signed JWT as opaque.
The [stock JWT handler example](../../examples/jwt-bearer/Program.cs) also
accepts the test issuer's ES256 bearer access tokens.

## Test JWT audience and scope in ASP.NET Core

A token can carry the right scope and still belong to a different API.
This .NET 10 example sends four requests to a real Kestrel route on
loopback. `FakeTenant` signs the test access tokens and serves public
keys in memory.

```sh
dotnet new web -n ApiCheck --framework net10.0
cd ApiCheck
dotnet add package Udibo.OAuth2.Testing
dotnet add package Udibo.OAuth2.AspNetCore
```

Replace `Program.cs` with this file and run `dotnet run --no-launch-profile`.

```csharp
using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;

using var tenant = new FakeTenant();
using var keys = tenant.CreateHttpClient();
var user = tenant.AddUser(["posts:read"]);
foreach (var audience in new[] { "blog", "calendar" })
    tenant.RegisterClient(new()
    {
        Id = audience + "-client", Audience = audience,
        AccessTokenFormat = AccessTokenFormat.Jwt,
        RedirectUris = [new("https://app.example/cb")]
    });

var reader = new JwksTokenReader<Caller, Person>(new()
{
    Issuer = tenant.Issuer, Audience = "blog",
    Jwks = new(tenant.Issuer, "/api/oauth2/jwks"),
    TrustedHttpClient = keys
}, new()
{
    GetClientAsync = (claims, _) =>
        Task.FromResult<Caller?>(new(claims.GetProperty("client_id").GetString()!)),
    GetUserAsync = (claims, _) =>
        Task.FromResult<Person?>(new(claims.GetProperty("sub").GetString()!))
});

var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
builder.WebHost.UseKestrelCore().ConfigureKestrel(o =>
    o.Listen(System.Net.IPAddress.Loopback, 0));
builder.Services.AddRouting();
builder.Services.AddAuthentication(ResourceAuthentication.Scheme)
    .AddUdiboOAuth2ResourceServer(new ResourceServer<Caller, Person>(reader));
builder.Services.AddAuthorizationBuilder().AddPolicy("read", p =>
    p.RequireScope(Scope.Parse("posts:read")));
await using var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/posts", () => "First post").RequireAuthorization("read");

await app.StartAsync();
try
{
    using var transport = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false };
    using var http = new HttpClient(transport) { BaseAddress = new Uri(app.Urls.Single()) };

    async Task<int> Read(string clientId, string scope)
    {
        var token = await tenant.IssueAccessTokenAsync(clientId, user, scope: Scope.Parse(scope));
        using var request = new HttpRequestMessage(HttpMethod.Get, "/posts");
        request.Headers.Authorization = new("Bearer", token.Expose());
        using var response = await http.SendAsync(request);
        return (int)response.StatusCode;
    }

    using var missing = await http.GetAsync("/posts");
    int[] statuses = [
        (int)missing.StatusCode,
        await Read("calendar-client", "posts:read"),
        await Read("blog-client", "openid"),
        await Read("blog-client", "posts:read")
    ];
    if (!statuses.SequenceEqual([401, 401, 403, 200]))
        throw new InvalidOperationException("Unexpected access decision.");
    Console.WriteLine(string.Join(" ", statuses));
}
finally
{
    await app.StopAsync();
}

// Supporting types
internal sealed record Caller(string Id) : IClient;
internal sealed record Person(string Id) : IUser;
```

Expect `401 401 403 200`. Without a bearer token the API asks for one.
A signed token for the calendar API also gets 401, even with `posts:read`.
The blog token with only `openid` passes authentication but lacks the
required scope, so the policy returns 403. Only the blog token with
`posts:read` succeeds.

The fixture issues a user token directly for each request. It skips
[browser sign-in](add-sign-in.md#test-server-side-pkce). The two records
stand in for application lookups. In a deployed API, check your own
records before allowing access. Use HTTPS, configure the issuer and key
URL from a trusted source and leave out the fixture's `TrustedHttpClient`.
Keep token values out of logs.
