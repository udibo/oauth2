<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Request};
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{AccessTokenFormat,ClientRegistration,GrantType,Scope,Secret};
use Udibo\OAuth2\Client\{CheckResource,ClientHttp,DirectClient,PermissionClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant,ManualClock};

final class TenantAdapterTest extends TestCase
{
    private const string ISSUER = 'https://tenant.example';
    private const string CALLBACK = 'https://app.example/callback';
    private FakeTenant $tenant;
    private Psr17Factory $factory;
    private ManualClock $clock;

    protected function setUp(): void
    {
        $this->factory = new Psr17Factory();
        $this->clock = new ManualClock(new DateTimeImmutable('@1700000000'));
        $this->tenant = new FakeTenant(self::ISSUER, $this->factory, $this->clock);
        $this->tenant->addUser('0', 'alex', ['read'], email: 'alex@example.test');
        $this->tenant->addOrganization('acme', 'team');
        $this->tenant->addMember('acme', '0');
        $this->tenant->addClient(new ClientRegistration('demo', [GrantType::AuthorizationCode,GrantType::RefreshToken], [self::CALLBACK], accessTokenFormat: AccessTokenFormat::Jwt));
    }

    public function testConfigurationAndShapeErrors(): void
    {
        $t = $this->tenant;
        $role = $t->defineOrganizationRole('editor');
        self::assertSame($role, $t->defineOrganizationRole('editor', ['write']));
        $t->grant(new CheckResource('project', '0'), 'user', '0', ['write'], 'editor');
        $t->deregisterPermission('write');
        foreach ([
            fn() => new FakeTenant(self::ISSUER . '/path', $this->factory, $this->clock),
            fn() => $t->addClient(new ClientRegistration('svc', [GrantType::ClientCredentials])),
            fn() => $t->addMember('unknown', '0'),
            fn() => $t->addOrganization('acme', 'name'),
            fn() => $t->linkAccount('missing', 'provider'),
            fn() => $t->defineOrganizationRole('editor', id: 'other'),
            fn() => $t->defineOrganizationRole('new', id: $role),
            fn() => $t->defineOrganizationRole('new', ['write']),
            fn() => $t->defineOrganizationRole('admin'),
            fn() => $t->grant(new CheckResource('project', 'x'), 'unsupported', '0', []),
            fn() => $t->defineOrganizationRole('invalid', [1]),
            fn() => $t->sendRequest(new Request('GET', 'https://other.example/path')),
            fn() => $t->handle(new \Nyholm\Psr7\ServerRequest('GET', 'https://other.example/path')),
        ] as $invalid) {
            try {
                $invalid();
                self::fail('Invalid fixture accepted');
            } catch (InvalidArgumentException|\Psr\Http\Client\ClientExceptionInterface $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }

    public function testNormalizedPsrOriginPreservesIssuer(): void
    {
        foreach (['https://Example.test','https://example.test:443'] as $issuer) {
            $tenant = new FakeTenant($issuer, $this->factory, $this->clock);
            $http = new ClientHttp($tenant, $this->factory, $this->factory);
            self::assertSame($issuer, $http->discover($issuer)->issuer);
        }
    }

    public function testPsrClientAndIssuerAdapter(): void
    {
        $t = $this->tenant;
        $http = new ClientHttp($t, $this->factory, $this->factory);
        $client = new DirectClient($http, $this->clock, new MemoryAuthRequestStorage($this->clock), self::ISSUER, 'demo', self::CALLBACK);
        $start = $client->login(new Scope('openid email profile offline_access'), ['organization' => 'team']);
        $request = new Request('GET', $start->url->expose());
        self::assertNotSame(200, $t->sendRequest($request)->getStatusCode());
        $t->signInAs('0', 'acme');
        $denied = $client->login(extra: ['organization' => 'unknown']);
        $location = $t->sendRequest(new Request('GET', $denied->url->expose()))->getHeaderLine('Location');
        self::assertStringContainsString('error=invalid_request', $location);
        self::assertStringContainsString('state=' . $denied->state->expose(), $location);
        self::assertNotSame(200, $t->sendRequest(new Request('GET', self::ISSUER . '/api/oauth2/authorize'))->getStatusCode());
        $callback = $t->sendRequest($request)->getHeaderLine('Location');
        $bundle = $client->callback($callback);
        self::assertNotNull($bundle->idToken);
        $check = new PermissionClient($http, self::ISSUER . '/api/check');
        self::assertTrue($check->checkPermissions($bundle->accessToken, 'read', new CheckResource('organization', 'acme'))->allowed('read'));
        $direct = $t->issueAccessToken('demo', '0');
        self::assertCount(3, explode('.', $direct->expose()));
        $t->removeMember('acme', '0');
        self::assertTrue($check->checkPermissions($direct, 'read')->allowed('read'));
        $headers = ['Authorization' => 'Bearer ' . $direct->expose()];
        $send = fn(string $path, string $body = '') => $t->sendRequest(new Request('POST', self::ISSUER . '/api/' . $path, $headers, $body))->getStatusCode();
        self::assertSame(409, $send('account/sessions/revoke-others'));
        self::assertSame(404, $send('account/unknown'));
        self::assertSame(400, $send('check', '{"permissions":[0]}'));
        self::assertSame(400, $send('check', '{"permissions":"0","resource":[]}'));
        self::assertSame(400, $send('check', '{"permissions":"0","resource":{"type":"project"}}'));
    }
}
