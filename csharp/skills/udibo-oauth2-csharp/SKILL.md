---
name: udibo-oauth2-csharp
description: Use Udibo.OAuth2 from .NET 10 to work with OAuth credentials, tokens, scopes and outbound HTTP.
license: MIT
compatibility: .NET 10 or later
metadata:
  version: "0.1.0"
  targets: "Udibo.OAuth2@0.1.0"
---

# Protect .NET applications with OAuth

Check the [export inventory](../../EXPORTS.md) for the installed version.
The full resource server, client and authorization server are still in development.

For an API, establish the trusted issuer, audience, algorithms and key source
from configuration. Never trust a token's key URL. Pass the application's
TimeProvider to verification. A signature alone cannot establish access.
Require issuer, audience, expiry, sender binding, revocation checks and the
[scopes](../../README.md) for the requested operation.

For an outbound client, inject an HttpClient with an appropriate transport.
Use PublicNetwork.CreateHandler when destinations must be publicly routable.
Keep credentials in Secret. Expose a value only at a wire or storage
boundary. Avoid logging requests, form fields and untrusted exception text.

Consult the [test inventory](../../VECTORS.md) before relying on experimental
features. Implement storage and grant hooks only against published contracts.
