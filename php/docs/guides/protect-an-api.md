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

## Require an organization and permissions

After authentication, pass the context and conditions to
ResourceServer::assertAuthorized. It checks scope first, then organization,
account roles, organization roles and permissions. Route any OAuth2Error
to the same server's refuse method. Run the protected operation only
after all conditions pass.

```php
<?php
use Udibo\OAuth2\{OrganizationRequirement,RequireConditions,Scope};

$conditions = new RequireConditions(
    scope: new Scope('reports:read'),
    organization: OrganizationRequirement::byId('org-42'),
    organizationRoles: ['auditor'],
    permissions: ['reports:export'],
);
```

Use bySlug for a slug and any for an active organization without a
specific ID. For conditional display use ResourceServer::hasScope to
apply the server's scope policy. Authorization::hasScope on the snapshot
performs a literal scope check.

## Protect a route in the browser application

Use `Bff::protect($resources, $scope)` as PSR-15 middleware when the API
runs in the same application. An explicit bearer token takes precedence.
For cookie requests send the configured CSRF header even on GET. The
handler reads the verified identity from the request attribute named by
`AuthenticatedContext::class`. The browser session token stays out of
the handler's headers. See the [reports route](../../examples/app-with-own-auth/serve.php).

Use `Bff::attachToken()` only before trusted middleware that already
checks bearer tokens. It adds the session token to the downstream request
and allows anonymous requests through. It cannot protect a route by itself.

When using encrypted cookie sessions, put your exception-to-response
middleware inside the BFF middleware. This lets the BFF return a rotated
session cookie even if the application handler throws.
