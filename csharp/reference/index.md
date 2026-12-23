# Udibo.OAuth2 for .NET

[Protect an API](xref:Udibo.OAuth2.ResourceServer%602) or
[connect a client](xref:Udibo.OAuth2.DirectClient). For browser sign-in,
use a [backend for frontend](xref:Udibo.OAuth2.Bff) to keep credentials
on the server. Install with `dotnet add package Udibo.OAuth2`.

## Packages

- [Udibo.OAuth2](xref:Udibo.OAuth2): resource servers, clients, the
  backend for frontend, the authorization server, scopes, tokens and
  secrets.
- [Udibo.OAuth2.AspNetCore](xref:Udibo.OAuth2.AspNetCore): ASP.NET Core
  resource authentication and routes for the authorization server, the
  backend for frontend and identity endpoints.
- [Udibo.OAuth2.Identity](xref:Udibo.OAuth2.Identity): accounts, password
  sign-in, MFA, passkeys and external sign-in.
- [Udibo.OAuth2.Testing](xref:Udibo.OAuth2.Testing): in-process issuer,
  fake tenant and manual clock for tests, with
  [store contracts](xref:Udibo.OAuth2.Testing.Contracts) that check your
  own stores.
- `Udibo.OAuth2.Cli`: the `udibo-oauth2` .NET tool for signing keys,
  key rotation and a local development identity provider.

See the [guides and applications](https://github.com/udibo/oauth2/tree/main/csharp/docs)
and the [documentation](https://www.udibo.com/docs/oauth2/csharp) for working examples.
