# Protect an API

Start with the [reports API](../../examples/api-service/index.php).
It mounts ResourceServer in front of a PSR-15 handler, requires reports:read
and verifies the Bearer challenge when credentials are missing.

Choose the reader for the credential your issuer provides.

| Issuer configuration | Reader |
| --- | --- |
| Signed JWT access tokens | JwksTokenReader with trusted issuer, audience and allowed algorithms |
| Opaque tokens | IntrospectionTokenReader with the API registration |
| Both formats | CombinedTokenReader with explicit JWT and introspection readers |
| Same application issues and verifies tokens | The token store's reader |

Build the verifier with a PSR-20 clock, response and stream factories.
Pass requests through process so OAuth refusals reach the caller with
their challenge. The inner handler gets AuthenticatedContext::class on
the request. Check application permissions there. A client credentials
token has no user and cannot establish a user session.

Use the original method and trusted public URL for DPoP proofs. Preserve
the Authorization and DPoP headers. Keep replay state shared across
workers. Leave the default refusal of proof-bound tokens as Bearer in place.

The [Laravel](../../laravel/README.md) and [Symfony](../../symfony/README.md)
adapters bridge native requests to the same verifier.
