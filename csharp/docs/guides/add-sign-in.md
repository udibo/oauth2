# Add browser sign-in

For a server-rendered app, start with [the browser backend](../../examples/app-with-external-auth/Program.cs).
Register the exact callback and allow authorization code with PKCE.
Select an HTTPS application origin from configuration. Never construct a
callback from an untrusted Host header.

If your application already signs people in,
[check its current provider](adopt-with-your-current-provider.md) for the
issuer, callback and audience before changing the handler. To connect an
external identity to an existing local account,
[match the provider and subject together](social-sign-in.md).

These examples test the backend. For the browser UI in a Blazor Web App,
see Microsoft's [OpenID Connect setup for Blazor](https://learn.microsoft.com/en-us/aspnet/core/blazor/security/blazor-web-app-with-oidc?view=aspnetcore-10.0).
If your app verifies passwords itself, start with
[sign-up and password login](add-login.md).

For this example, run `dotnet add package Udibo.OAuth2` in a .NET 10 web
project and put `using Udibo.OAuth2;` at the top of `Program.cs`.

```csharp
var backend = new Bff(new()
{
    Origin = new("https://app.example"), Issuer = new("https://login.example"),
    ClientId = "blog", Scope = Scope.Parse("openid profile"),
    Sessions = new MemorySessionStore(), Pending = new MemoryAuthRequestStorage(shared: true)
});
var next = backend.LoginContinuation("/posts");
if (!next.StartsWith("/auth/login", StringComparison.Ordinal)) throw new InvalidOperationException();
```

To connect the backend to ASP.NET Core, run
`dotnet add package Udibo.OAuth2.AspNetCore` and add
`using Udibo.OAuth2.AspNetCore;` at the top of `Program.cs`.
Register the singleton with `AddUdiboOAuth2Bff` and call `MapUdiboOAuth2Bff`.
Redirect the browser to the continuation. Keep the callback query out of
HTTP logs. Send `x-csrf: 1` for session requests with cookies, logout and
every proxied request, including GET. Keep the app and backend same-origin.

These memory stores suit one development process. For multiple instances
share the pending store, refresh leases and binding secret. A successful
refresh can replace the cookie even if the API later refuses access.
See [Use Udibo](use-udibo.md) for a complete DirectClient round trip.

## Try ASP.NET Core on loopback

Use one process and in-memory sessions for this test. Start in an empty
directory. For the [local provider](../../../python/docs/guides/run-a-local-identity-provider.md),
use Python 3.11 or later in a fresh virtual environment and run
`python -m pip install udibo-oauth2`. Save this as `idp.json`.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "consent": "auto",
  "scopesSupported": [
    "openid",
    "profile",
    "email",
    "orders:read"
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": [
        "http://127.0.0.1:3100/auth/callback"
      ],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com"
      }
    }
  ]
}
```

Run `udibo-oauth2 idp dev --config idp.json`. Keep both terminals open while
you test. In a second terminal, use the same directory.

With .NET 10, create the project and install the adapter.

```sh
dotnet new web -o Browser
cd Browser
dotnet add package Udibo.OAuth2.AspNetCore
```

Replace `Program.cs` with the following. A link sends GET to login.
The orders route passes the cookie and CSRF header to `ProtectAsync`
and copies each session cookie back even when the API refuses access.
Use the dedicated client only with the fixed test issuer. It disables
redirects and cookie storage.

```csharp
using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;

var builder = WebApplication.CreateBuilder();
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
const string origin = "http://127.0.0.1:3100";
var issuer = new Uri("http://127.0.0.1:9000");
using var http = new HttpClient(new SocketsHttpHandler
{
    UseCookies = false, AllowAutoRedirect = false, UseProxy = false
});
var backend = new Bff(new()
{
    Origin = new(origin), Issuer = issuer, ClientId = "web-app", ClientSecret = new Secret("dev-secret"),
    Cookie = new() { Secure = false }, AllowInsecureEndpoints = true, TrustedHttpClient = http,
    Scope = Scope.Parse("openid profile orders:read"),
    Sessions = new MemorySessionStore(), Pending = new MemoryAuthRequestStorage(shared: true)
});
var reader = new JwksTokenReader<Caller, Person>(new()
{
    Issuer = issuer, Audience = "https://api.example.com",
    Jwks = new(issuer, "/jwks"), TrustedHttpClient = http
}, new()
{
    GetClientAsync = (claims, _) =>
        Task.FromResult<Caller?>(new(claims.GetProperty("client_id").GetString()!)),
    GetUserAsync = (claims, _) =>
        Task.FromResult<Person?>(new(claims.GetProperty("sub").GetString()!))
});
var api = new ResourceServer<Caller, Person>(reader);
builder.Services.AddUdiboOAuth2Bff(backend);
await using var app = builder.Build();
app.MapUdiboOAuth2Bff();
app.MapGet("/api/orders", Orders);
async Task Orders(HttpContext ctx)
{
    using var request = new HttpRequestMessage(HttpMethod.Get, origin + "/api/orders");
    foreach (var name in new[] { "Cookie", "X-CSRF" })
        request.Headers.TryAddWithoutValidation(name, ctx.Request.Headers[name].ToArray());
    using var result = await backend.ProtectAsync(request, api, (auth, _) =>
        Task.FromResult(new HttpResponseMessage { Content = new StringContent(auth.Token.User!.Id) }),
        new RequireConditions { Scope = Scope.Parse("orders:read") }, ctx.RequestAborted);
    ctx.Response.StatusCode = (int)result.StatusCode;
    if (result.Headers.TryGetValues("Set-Cookie", out var cookies))
        foreach (var cookie in cookies) ctx.Response.Headers.Append("Set-Cookie", cookie);
    await result.Content.CopyToAsync(ctx.Response.Body);
}
app.MapGet("/", () => Results.Content("""
<a href="/auth/login">Sign in</a>
<button id="orders">Orders</button> <button id="logout">Sign out</button>
<output></output>
<script>
  const headers = {"X-CSRF": "1"};
  document.querySelector("#orders").onclick = async () => {
    const r = await fetch("/api/orders", {headers});
    document.querySelector("output").textContent = r.status + " " + await r.text();
  };
  document.querySelector("#logout").onclick = async () => {
    const r = await fetch("/auth/logout", {method: "POST", headers});
    if (r.ok) location.replace("/");
  };
</script>
""", "text/html"));
if (Environment.GetEnvironmentVariable("RUN_BROWSER") == "1") await app.RunAsync(origin);

// Supporting types
internal sealed record Caller(string Id) : IClient;
internal sealed record Person(string Id) : IUser;
```

Set `RUN_BROWSER=1` to start the listener. Without it the example only
builds the application so it can run in documentation tests.

```sh
RUN_BROWSER=1 dotnet run --no-launch-profile
```

Open <http://127.0.0.1:3100/> and choose **Sign in**. Use
`alice@example.com` and `password`. **Orders** should show 200 and
`user-alice`. Choose **Sign out**, then **Orders** again and expect 401.
This ends the app session. The provider can still remember the user.
Use the demo credentials and HTTP settings only on loopback.

## Test server-side PKCE

`Udibo.OAuth2` supports the OAuth 2.0 authorization code flow with S256
PKCE in a C# server application. `DirectClient.LoginAsync` stores the
verifier in the pending request and sends a challenge in the browser
URL. `HandleAuthorizationCallbackAsync` takes that request once and
uses the verifier to exchange the code. See [RFC 7636, section 4](https://www.rfc-editor.org/rfc/rfc7636.html#section-4).

Use `Udibo.OAuth2.Testing` to run both redirects against an in-process
issuer. This example registers a public client to exercise PKCE without
a client secret. For a confidential registration, configure client
authentication as well.

```sh
dotnet new web -n SignInCheck --framework net10.0
cd SignInCheck
dotnet add package Udibo.OAuth2.Testing
```

Replace `Program.cs` with the following code. Put `using Udibo.OAuth2;`
and `using Udibo.OAuth2.Testing;` at the top. Run
`dotnet run --no-launch-profile`.

```csharp
using var tenant = new FakeTenant();
using var http = tenant.CreateHttpClient();
var callback = new Uri("https://app.example/callback");
var app = tenant.AddClient(callback, confidential: false);
tenant.SignInAs(tenant.AddUser(["posts:read"]));
var pending = new MemoryAuthRequestStorage();
var client = new DirectClient(new()
{
    Issuer = tenant.Issuer,
    ClientId = app.Id,
    RedirectUri = callback,
    Scope = Scope.Parse("openid"),
    AuthRequestStorage = pending,
    TrustedHttpClient = http
});
var login = await client.LoginAsync();
var query = System.Web.HttpUtility.ParseQueryString(login.Url.Query);
if (query["code_challenge_method"] != "S256" ||
    query["code_challenge"]?.Length != 43 ||
    query["code_verifier"] != null)
    throw new InvalidOperationException("Unexpected authorization URL.");

using var browser = await http.GetAsync(login.Url);
var location = browser.Headers.Location
    ?? throw new InvalidOperationException("Missing callback.");
var result = await client.HandleAuthorizationCallbackAsync(location);
if (result.Tokens.IdToken is null)
    throw new InvalidOperationException("Incomplete callback.");
Console.WriteLine("S256 exchange complete");
```

Expect `S256 exchange complete`. The test checks for a 43-character
challenge and no verifier in the URL. It then requires an ID token after
the exchange. Keep the same client for the two steps of this test. A
new client creates a different binding for pending requests. In an app
with multiple users, keep one user's tokens separate from another's
and bind each callback to the browser that started sign-in.

## Attach tokens to an existing application session

Choose `BffSessionMode.Shared` only if your app manages the session and
its lifetime. Configure the same cookie name and attributes, and implement
`UpdateAsync` so a missing or revoked record cannot be recreated. Rotate
the session ID at login or when attaching credentials. An unchanged ID
keeps its original cookie attributes. `SharedCookieMaxAge` controls new
cookies. A cross-site callback can omit a Strict cookie. Without a cookie
the backend creates a session. Logout destroys the entire shared session.
