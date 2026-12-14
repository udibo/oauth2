# Make a protected request

Install the .NET 10 SDK and follow the [repository instructions](../AGENTS.md)
to restore the unreleased projects. In `csharp/` run
`dotnet run --project examples/api-service -- --smoke`. The app starts
Kestrel on a free loopback port and creates a temporary issuer.

An anonymous request to `/posts` receives a 401 challenge. A valid token
with only `openid` receives 403. The final request succeeds because the issuer
granted `posts:read`. The [application](../examples/api-service/Program.cs)
checks the signature, issuer and audience before the endpoint policy runs.

A scope is an immutable set. After authentication, check an entire
requirement with one containment test.

```csharp
var granted = Scope.Parse("posts:read profile");
if (!granted.Contains(Scope.Parse("posts:read"))) throw new UnauthorizedAccessException();
```

Next, [configure the issuer](guides/protect-an-api.md) or
[connect a browser](guides/add-sign-in.md).
