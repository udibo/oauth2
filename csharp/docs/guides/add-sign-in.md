# Add browser sign-in

For a server-rendered app, start with [the browser backend](../../examples/app-with-external-auth/Program.cs).
Register the exact callback and allow authorization code with PKCE.
Select an HTTPS application origin from configuration. Never construct a
callback from an untrusted Host header.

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

Register the singleton with `AddUdiboOAuth2Bff` and call `MapUdiboOAuth2Bff`.
Redirect the browser to the continuation. Keep the callback query out of
HTTP logs. Send `x-csrf: 1` for session requests with cookies, logout and
every proxied request, including GET. Keep the app and backend same-origin.

These memory stores suit one development process. For multiple instances
share the pending store, refresh leases and binding secret. A successful
refresh can replace the cookie even if the API later refuses access.
See [Use Udibo](use-udibo.md) for a complete DirectClient round trip.
