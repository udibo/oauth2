# Use Udibo with ASP.NET Core

Start with [a protected API](../../examples/api-service/Program.cs).
Configure the issuer and audience your application trusts. A signature
establishes who issued the token. Use the endpoint policy to decide which
operations the caller may perform.

## Connect your application

1. [Get started with Udibo](https://www.udibo.com/docs/identity/get-started).
   Set the trusted issuer to `https://{tenant-id}.udibo.com`, replacing
   the placeholder with your tenant ID.
2. Register the exact HTTPS callback. The browser backend defaults to
   `/auth/callback` on your application's origin. Enable authorization code
   with PKCE and grant `openid` plus the scopes the application needs.
3. For a confidential registration, set `BffOptions.ClientId` and load
   `BffOptions.ClientSecret` as a `Secret` from the application's secret
   manager. Keep it on the server. The [browser backend](../../examples/app-with-external-auth/Program.cs)
   example uses a public registration and omits that secret.
4. Keep pending sign-ins separate for each browser. Omit
   `TrustedHttpClient` for the hosted issuer so the built-in transport
   checks public addresses.

The next sample uses a test tenant so you can run the entire
browser round trip locally. In a web app redirect the browser to
`login.Url` and pass the returned callback URL to the same session's client.

Use the [NuGet project](../quickstart.md#start-with-nuget) and run each example separately as `Program.cs`.

<!-- sample: sign-in -->
```csharp
using var tenant = new FakeTenant();
using var http = tenant.CreateHttpClient();
var callback = new Uri("https://app.example/callback");
var app = tenant.AddClient(callback, confidential: false);
tenant.SignInAs(tenant.AddUser(["posts:read"]));
var client = new DirectClient(new()
{
    Issuer = tenant.Issuer, ClientId = app.Id, RedirectUri = callback,
    Scope = Scope.Parse("openid"), TrustedHttpClient = http
});
var login = await client.LoginAsync();
using var browser = await http.GetAsync(login.Url);
var result = await client.HandleAuthorizationCallbackAsync(browser.Headers.Location!);
if (result.Tokens.IdToken is null) throw new InvalidOperationException();
```

## Check current permissions

A protected API can ask the service for a current decision before writing.
Send the access token to `/api/check` at your configured issuer.
Set `CheckPermissionsOptions.Endpoint` to the full HTTPS URL. Supply the organization
the action targets so the client can verify the echoed resource. Ignore
any permission the caller asserts in a request body. Deny access on a failed
check or when the service is unavailable.

<!-- sample: check-permissions -->
```csharp
using var tenant = new FakeTenant();
using var http = tenant.CreateHttpClient();
var user = tenant.AddUser([]);
var organization = tenant.AddOrganization();
tenant.AddMember(organization, user, ["posts:write"]);
var access = await tenant.IssueAccessTokenAsync(tenant.Client.Id, user, organization);
var checker = new PermissionChecker(new()
{
    Endpoint = new(tenant.Issuer, "/api/check"), TrustedHttpClient = http
});
var decision = await checker.CheckPermissionsAsync(access, ["posts:write"],
    new CheckResource("organization", organization));
if (!decision.Allowed("posts:write")) throw new UnauthorizedAccessException();
```

Both samples use `Udibo.OAuth2` and `Udibo.OAuth2.Testing`. In your
application use the issuer and check URL from trusted configuration. Omit
`TrustedHttpClient` to keep the built-in public network checks.
