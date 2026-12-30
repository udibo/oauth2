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

## Check an MCP route with OAuth in PHP

Put `ResourceServer` in front of your HTTP handler for a remote MCP
server. Set the expected audience to the full resource URL, including
`/mcp`. Your application serves [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728)
at `/.well-known/oauth-protected-resource/mcp` and adds that URL to the
Bearer challenge.

Use PHP 8.4 with `composer require udibo/oauth2:^0.10 nyholm/psr7`.
Save this separate program as `mcp.php` beside `composer.json` and run
`php -d zend.assertions=1 mcp.php`. The issuer and requests stay in
memory. The test accepts only `POST` with `application/json` at `/mcp`
and uses one application scope, `reports:read`.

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

$origin = 'https://reports.example';
$resource = $origin . '/mcp';
$metadata = $origin . '/.well-known/oauth-protected-resource/mcp';
$issuer = 'https://issuer.example';
$scope = 'reports:read';

// In-memory test issuer.
$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());
$tenant = new FakeTenant($issuer, $factory, $clock);
$tenant->addUser('42', 'ada');
foreach (['app' => $resource, 'site' => $origin] as $id => $audience) {
    $client = new ClientRegistration($id, accessTokenFormat: AccessTokenFormat::Jwt);
    $tenant->addClient($client, audience: $audience);
}

$reader = new JwksTokenReader(
    new ClientHttp($tenant, $factory, $factory),
    $clock, $issuer, $resource, $issuer . '/api/oauth2/jwks',
    TokenProjection::standard(), ['ES256'],
);
$guard = new ResourceServer(
    $reader, $clock, $factory, $factory, requiredScope: new Scope($scope),
);
$next = new class implements RequestHandlerInterface {
    public array $calls = [];

    public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        $context = $request->getAttribute(AuthenticatedContext::class);
        $this->calls[] = $context->token->client->registration()->id;
        return new Response(204);
    }
};
$route = static function (ServerRequestInterface $request) use (
    $resource, $metadata, $issuer, $scope, $guard, $next,
): ResponseInterface {
    $method = $request->getMethod();
    $uri = (string) $request->getUri();
    if ($method === 'GET' && $uri === $metadata) {
        return new Response(200, ['Content-Type' => 'application/json'], json_encode([
            'resource' => $resource, 'authorization_servers' => [$issuer],
            'scopes_supported' => [$scope], 'bearer_methods_supported' => ['header'],
        ], JSON_THROW_ON_ERROR));
    }
    if ($method !== 'POST' || $uri !== $resource) {
        return new Response(404);
    }
    if ($request->getHeaderLine('Content-Type') !== 'application/json') {
        return new Response(415);
    }
    $response = $guard->process($request, $next);
    $status = $response->getStatusCode();
    if ($status !== 401 && $status !== 403) {
        return $response;
    }
    $fields = $response->getHeader('WWW-Authenticate');
    if (count($fields) !== 1 || !str_starts_with($fields[0], 'Bearer ')) {
        return $response;
    }
    $challenge = $fields[0];
    if (str_contains($challenge, 'resource_metadata=')) {
        return $response;
    }
    $challenge .= ', resource_metadata="' . $metadata . '"';
    if ($status === 401 && !str_contains($challenge, 'scope=')) {
        $challenge .= ', scope="' . $scope . '"';
    }
    return $response->withHeader('WWW-Authenticate', $challenge);
};

$post = new ServerRequest('POST', $resource, ['Content-Type' => 'application/json']);
assert($route($post->withoutHeader('Content-Type'))->getStatusCode() === 415);
$missing = $route($post);
assert($missing->getStatusCode() === 401);
$header = $missing->getHeaderLine('WWW-Authenticate');
assert(str_starts_with($header, 'Bearer '));
assert(str_contains($header, 'resource_metadata="' . $metadata . '"'));
assert(str_contains($header, 'scope="reports:read"'));
$info = $route(new ServerRequest('GET', $metadata));
assert($info->getStatusCode() === 200);
$doc = json_decode((string) $info->getBody(), true, flags: JSON_THROW_ON_ERROR);
assert($doc['resource'] === $resource && $doc['authorization_servers'] === [$issuer]);
assert($doc['scopes_supported'] === [$scope] && $doc['bearer_methods_supported'] === ['header']);

$call = static function (string $client, string $grant) use ($tenant, $route, $post) {
    $token = $tenant->issueAccessToken($client, '42', scope: new Scope($grant));
    return $route($post->withHeader('Authorization', 'Bearer ' . $token->expose()));
};
$other = $call('site', $scope);
assert($other->getStatusCode() === 401);
assert(str_contains($other->getHeaderLine('WWW-Authenticate'), 'invalid_token'));
$denied = $call('app', 'reports:write');
assert($denied->getStatusCode() === 403);
$challenge = $denied->getHeaderLine('WWW-Authenticate');
assert(str_contains($challenge, 'insufficient_scope') && str_contains($challenge, 'scope="reports:read"'));
$ok = $call('app', $scope);
assert($ok->getStatusCode() === 204 && $next->calls === ['app']);
$responses = [$missing, $info, $other, $denied, $ok];
echo implode(' ', array_map(fn ($r) => $r->getStatusCode(), $responses)), PHP_EOL;
```

Expect `401 200 401 403 204`. The first request has no token. Its
`401` points to the public metadata, which returns `200`. A token for
`https://reports.example` lacks the `/mcp` audience and gets `401`.
A token for the right audience with only `reports:write` gets `403`.
Only the token with the full audience and `reports:read` reaches the
test handler.

The `204` stops at HTTP authorization. Connect your MCP implementation
there. Check each tool and record against the verified caller before
returning data. Protect every MCP method you expose and keep the token
at this resource. For the client side, [check the challenge and metadata](https://www.udibo.com/docs/identity/mcp-oauth-discovery#check-the-challenge-and-metadata-without-credentials)
before signing in.

## Require an organization and permissions

After authentication, pass the context and conditions to
ResourceServer::assertAuthorized. It checks scope first, then organization,
account roles, organization roles and permissions. Route any OAuth2Error
to the same server's refuse method. Run the protected operation only
after all conditions pass.

```php
<?php
require_once 'vendor/autoload.php';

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
For cookie requests send the configured CSRF header even on GET.
For example, on the same origin use
`await fetch("/api/reports", { headers: { "x-csrf": "1" } })`.
Use the same header for proxied requests. The
handler reads the verified identity from the request attribute named by
`AuthenticatedContext::class`. The browser session token stays out of
the handler's headers. See the [reports route](../../examples/app-with-own-auth/serve.php).

Use `Bff::attachToken()` only before trusted middleware that already
checks bearer tokens. It adds the session token to the downstream request
and allows anonymous requests through. It cannot protect a route by itself.

When using encrypted cookie sessions, put your exception-to-response
middleware inside the BFF middleware. This lets the BFF return a rotated
session cookie even if the application handler throws.
