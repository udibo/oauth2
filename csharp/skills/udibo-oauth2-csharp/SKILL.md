---
name: udibo-oauth2-csharp
description: Protect an ASP.NET Core API, connect a .NET app to an issuer, or implement authorization and account flows with Udibo.OAuth2.
---

# Integrate OAuth with .NET

Package version: 0.3.0

[Install matching package versions](../../README.md) from NuGet on .NET 10
or later. Check [upgrade support](../../docs/stability.md).

Ask for explicit approval before extending a session’s lifetime or disabling
issuer, audience, CSRF or callback address checks.

1. Configure issuer, audience and callback from trusted settings. Register
   [resource authentication](../../docs/guides/protect-an-api.md) and require
   scope per route. Check 401, 403 and success.
   Reject proof-bound tokens as Bearer. Test with `Confirmation = new(key.Thumbprint)`
   in the issuer's store. A key alone cannot bind tokens.
2. Use a singleton [BFF](../../docs/guides/add-sign-in.md) with shared session
   and pending stores. Isolate direct clients per session. Require CSRF
   on cookie reads and writes. Expect 302 on GET login and callback, 303
   on POST logout. Check `isAuthenticated` on the session response.
   In TestServer set RawTarget and omit empty Cookie headers.
   For renewal, enable issuer refresh and give the web client
   `GrantType.RefreshToken`. Advance TimeProvider to expiry. Session
   metadata reads alone do not refresh. Call `ProtectAsync` and verify
   token replacement. Preserve session limits.
3. Test with `Udibo.OAuth2.Testing.MemoryAuthorizationServer`. Give a confidential worker
   only `GrantType.ClientCredentials`. On its `DirectClient`, await
   `GetClientCredentialsTokenAsync(Scope.Parse("read"), ct)`. For a bad secret
   check `UpstreamOAuth2Exception.Code` for `ErrorCode.InvalidClient`.
4. [Hosted permissions](../../docs/guides/use-udibo.md) require an explicit
   organization. Users control accounts and registrations.
5. [Issuers](../../docs/guides/host-an-authorization-server.md) must protect signing
   keys, restrict grants and run [store contracts](../../docs/guides/testing.md).
   Keep credentials and upstream errors private. Propagate cancellation.
