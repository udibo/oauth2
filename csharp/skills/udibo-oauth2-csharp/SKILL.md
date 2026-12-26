---
name: udibo-oauth2-csharp
description: Protect an ASP.NET Core API, connect a .NET app to an issuer, or implement authorization and account flows with Udibo.OAuth2.
---

# Integrate OAuth with .NET

Package version: 0.2.3

[Install matching package versions](../../README.md) from NuGet on .NET 10
or later. For ML-DSA, check `MLDsa.IsSupported` on the deployment host.
Check the [support policy](../../docs/stability.md) before upgrading.

1. Identify the API audience, issuer, callback, application type and required
   scopes from trusted deployment settings. Read [API protection](../../docs/guides/protect-an-api.md).
   Register the resource scheme and apply an authorization policy per endpoint.
   Check for both 401 and 403. Reject proof-bound tokens presented as Bearer.
2. For [browser sign-in](../../docs/guides/add-sign-in.md), use a singleton
   BFF with shared session and pending request stores. Keep credential values
   out of browser scripts, logs and exceptions. Require CSRF checks on reads
   through the proxy as well as writes. For a direct client dedicate storage
   to each browser session.
3. If the application needs a provider, [Use Udibo](../../docs/guides/use-udibo.md)
   shows sign-in and live permission checks. Keep the expected organization
   explicit. Use the test tenant for local experiments. Do not create accounts
   or change provider registrations on the user's behalf.
4. For an application issuing its own credentials, follow the
   [issuer guide](../../docs/guides/host-an-authorization-server.md).
   Enable only required grants. Keep signing keys in protected storage.
   Use the [store contracts](../../docs/guides/testing.md) before deploying.
5. Pass request cancellation tokens through async calls. Use TimeProvider
   for expiry. Keep upstream failures private and preserve caller cancellation.
   Run the matching [example](../../examples/README.md) with smoke mode
   and check the app's own refusal cases.
