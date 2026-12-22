# Protect an API

Start with the [reports API](../../examples/api-service/index.php).
It mounts ResourceServer in front of a PSR-15 handler, requires reports:read
and verifies the Bearer challenge when credentials are missing.
[Run the two requests](../quickstart.md#protect-a-route) to check the
status code and response for each case.

Choose the reader for the credential your issuer provides.

| Issuer configuration | Reader |
| --- | --- |
| Signed JWT access tokens | JwksTokenReader with trusted issuer, audience and allowed algorithms |
| Opaque tokens | IntrospectionTokenReader with the API registration |
| Both formats | CombinedTokenReader with explicit JWT and introspection readers |
| Same application issues and verifies tokens | The token store's reader |

For an existing token database, implement [the token reader interface](../extension-points.md).
Return the matching token with its client and optional user, or `null`
for an unrecognized credential.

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

## Validate a JWT in PSR-15 middleware

A valid signature alone cannot authorize a report download. Bind the
reader to the trusted issuer, audience and public key URL. Then require
`reports:read` before the [PSR-15 handler](https://www.php-fig.org/psr/psr-15/)
runs. The handler reads the authenticated client from a request attribute.

With PHP 8.4, run `composer require udibo/oauth2 nyholm/psr7`. Save this
program beside `composer.json` as `reports.php` and run
`php -d zend.assertions=1 reports.php` from that directory. The fixture
signs JWT access tokens and serves the public keys in memory.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\{Factory\Psr17Factory, Response, ServerRequest};
use Psr\Http\Message\{ResponseInterface, ServerRequestInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\{AccessTokenFormat, ClientRegistration, Scope};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Resource\{AuthenticatedContext, JwksTokenReader, ResourceServer, TokenProjection};
use Udibo\OAuth2\Testing\{FakeTenant, ManualClock};

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());
$issuer = 'https://issuer.example';
$api = 'https://reports.example';
$tenant = new FakeTenant($issuer, $factory, $clock);
$client = new ClientRegistration('web', accessTokenFormat: AccessTokenFormat::Jwt);
$tenant->addClient($client, audience: $api);
$tenant->addUser('42', 'ada');

$reader = new JwksTokenReader(
    new ClientHttp($tenant, $factory, $factory),
    $clock, $issuer, $api, $issuer . '/api/oauth2/jwks',
    TokenProjection::standard(), ['ES256'],
);
$server = new ResourceServer(
    $reader, $clock, $factory, $factory, requiredScope: new Scope('reports:read'),
);
$reports = new class implements RequestHandlerInterface {
    public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        $context = $request->getAttribute(AuthenticatedContext::class);
        $id = $context->token->client->registration()->id;
        return new Response(200, ['Cache-Control' => 'no-store'], $id);
    }
};

$request = new ServerRequest('GET', $api . '/reports');
$export = $tenant->issueAccessToken('web', '42', scope: new Scope('reports:export'));
$denied = $server->process($request->withHeader('Authorization', 'Bearer ' . $export->expose()), $reports);
assert($denied->getStatusCode() === 403);
assert(str_contains($denied->getHeaderLine('WWW-Authenticate'), 'insufficient_scope'));

$read = $tenant->issueAccessToken('web', '42', scope: new Scope('reports:read'));
$allowed = $request->withHeader('Authorization', 'Bearer ' . $read->expose());
$ok = $server->process($allowed, $reports);
assert($ok->getStatusCode() === 200 && (string) $ok->getBody() === 'web');

$clock->advance(3660);
$expired = $server->process($allowed, $reports);
assert($expired->getStatusCode() === 401);
assert(str_contains($expired->getHeaderLine('WWW-Authenticate'), 'invalid_token'));
echo $denied->getStatusCode(), ' ', $ok->getStatusCode(), ' ', $expired->getStatusCode(), "\n";
```

The output is `403 200 401`. The export token fails the scope check.
The read token reaches the handler and returns the client ID. After the
[manual clock](testing.md#control-time-without-sleeping) advances 61 minutes,
the same read token has passed its one-hour lifetime and the reader's
default 30-second clock allowance. A fresh read token can resolve that
401. The original 403 requires a grant that includes the read scope.

Use a real clock and an HTTPS transport with a deadline in production.
Keep the key URL in trusted issuer configuration. The path
`/api/oauth2/jwks` belongs to this test fixture.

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
