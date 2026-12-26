---
name: udibo-oauth2-csharp
description: Protect an ASP.NET Core API, connect a .NET app to an issuer, or implement authorization and account flows with Udibo.OAuth2.
---

# Integrate OAuth with .NET

Package version: 0.3.0

[Install matching package versions](../../README.md) from NuGet on .NET 10
or later. For ML-DSA, check `MLDsa.IsSupported` on the deployment host.
Check the [support policy](../../docs/stability.md) before upgrading.

1. Configure issuer, audience and callback from trusted settings. Register
   [resource authentication](../../docs/guides/protect-an-api.md) and require
   scope per route. Check 401, 403 and success.
   Reject proof-bound tokens as Bearer. Test with `Confirmation = new(key.Thumbprint)`
   in the test issuer's store. A client key alone does not establish binding.
2. Use a singleton [BFF](../../docs/guides/add-sign-in.md) with shared session
   and pending stores. Isolate direct clients per session. Require CSRF
   on cookie reads and writes. Check the logout redirect and session clearing.
   In TestServer populate RawTarget
   and omit empty Cookie headers.
3. Test locally with `MemoryAuthorizationServer` from `Udibo.OAuth2.Testing`.
   Use `Udibo.OAuth2.AspNetCore` for middleware. Give a confidential worker
   only `GrantType.ClientCredentials`. On its `DirectClient`, await
   `GetClientCredentialsTokenAsync(Scope.Parse("read"), ct)`.
4. [Hosted permissions](../../docs/guides/use-udibo.md) require an explicit
   organization. Never create accounts or change registrations for users.
5. [Issuers](../../docs/guides/host-an-authorization-server.md) must protect signing
   keys, restrict grants and run [store contracts](../../docs/guides/testing.md).
   Keep credentials and upstream errors private. Propagate cancellation,
   use TimeProvider and run the [smoke example](../../examples/README.md).
