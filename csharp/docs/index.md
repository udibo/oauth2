# OAuth 2.0 for .NET

[Protect an API](guides/protect-an-api.md) with ASP.NET Core or
[add sign-in](guides/add-sign-in.md) to an application. Start with the
[quickstart](quickstart.md) to exercise a protected route without an account.
The packages target .NET 10. Install them with `dotnet add package Udibo.OAuth2`.

Updating an existing application? Follow the [C# upgrade steps](stability.md#upgrade-an-existing-application).

To check both sides of a sign-in, [test server-side PKCE](guides/add-sign-in.md#test-server-side-pkce)
or [verify your ASP.NET Core issuer routes](guides/host-an-authorization-server.md#check-aspnet-core-routes).

## Connect an application

- [Use Udibo](guides/use-udibo.md) for hosted sign-in and current permission decisions.
- [Keep your current provider](guides/adopt-with-your-current-provider.md) while adding resource policies.
- [Run a local identity provider](guides/run-a-local-identity-provider.md) for development.
- [Test clients, storage and endpoints](guides/testing.md).

## Issue tokens for your application

Start with [the authorization server](guides/host-an-authorization-server.md).
For an application that manages accounts, [add login](guides/add-login.md)
and choose [MFA](guides/add-mfa.md), [passkeys](guides/add-passkeys.md),
[passwordless email](guides/passwordless.md) or [social sign-in](guides/social-sign-in.md).
[Password migration](guides/migrate-passwords.md) covers imported credentials.

See [extension points](extension-points.md), [support and stability](stability.md)
and [working applications](../examples/README.md). Examples assume the
`Udibo.OAuth2`, `Udibo.OAuth2.AspNetCore`, `Udibo.OAuth2.Identity` and
`Udibo.OAuth2.Testing` namespaces where relevant.
