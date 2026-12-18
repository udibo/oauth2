# Udibo.OAuth2.AspNetCore

Register the Udibo OAuth2 authentication scheme with AddUdiboOAuth2ResourceServer. Use RequireScope and RequirePermission on named policies. Apply the policy to each protected endpoint. The same package provides minimal API mappings for browser backends and authorization servers.

Targets .NET 10. Use matching Udibo.OAuth2 package versions.

[Guide](https://github.com/udibo/oauth2/blob/main/csharp/docs/guides/protect-an-api.md) | [Examples](https://github.com/udibo/oauth2/tree/main/csharp/examples)

To host an OAuth 2.0 authorization server, register a server with
`AddUdiboOAuth2AuthorizationServer` and map the endpoints with
`MapUdiboOAuth2AuthorizationServer`. [Check discovery and the token route
on Kestrel](https://github.com/udibo/oauth2/blob/main/csharp/docs/guides/host-an-authorization-server.md#check-aspnet-core-routes).
For a browser backend, [test the client's PKCE exchange](https://github.com/udibo/oauth2/blob/main/csharp/docs/guides/add-sign-in.md#test-server-side-pkce).
