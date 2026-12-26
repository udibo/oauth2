# Make a protected request

## Start with NuGet

With the .NET 10 SDK, follow the [ASP.NET Core API test](guides/protect-an-api.md#test-jwt-audience-and-scope-in-aspnet-core)
in an empty directory. It creates a web project, installs the packages and
sends four requests to a local API. Expect `401 401 403 200`. The second
401 shows that the API refuses a token meant for a different audience.

## Run the repository example

To try the three-request example, check out this repository and install .NET SDK
10.0.405, the exact version [`global.json`](../global.json) pins. Then
in `csharp/` run
`dotnet run --project examples/api-service -- --smoke`. The app starts
Kestrel on a free loopback port and creates a temporary issuer.

An anonymous request to `/posts` receives a 401 challenge. A valid token
with only `openid` receives 403. The final request succeeds because the issuer
granted `posts:read`. The [application](../examples/api-service/Program.cs)
checks the signature, issuer and audience before the endpoint policy runs.

## Check a scope

In a .NET 10 console project, run `dotnet add package Udibo.OAuth2` and put
`using Udibo.OAuth2;` at the top of `Program.cs`. A scope is an immutable
set. Check an entire requirement with one containment test.

```csharp
var granted = Scope.Parse("posts:read profile");
if (!granted.Contains(Scope.Parse("posts:read"))) throw new UnauthorizedAccessException();
```

Next, [configure the issuer](guides/protect-an-api.md) or
[connect a browser](guides/add-sign-in.md).
