<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Request};
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientRegistration,GrantType,Scope,Secret};
use Udibo\OAuth2\Client\{CheckResource,ClientHttp,DirectClient,TokenBundle};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant,ManualClock};
use Udibo\OAuth2\Testing\Contract\{TenantContract,TenantContractClient,TenantContractFixtureInterface};

final class TenantContractTest extends TestCase
{
    use TenantContract;

    protected function tenantFixture(): TenantContractFixtureInterface
    {
        return new TestApplication();
    }
}

final class TestApplication implements \Udibo\OAuth2\Testing\Contract\PermissionDeregistrationFixtureInterface
{
    private const string CALLBACK = 'https://app.example/callback';
    private readonly FakeTenant $fake;
    private readonly TenantContractClient $app;
    private readonly ClientHttp $transport;
    private readonly DirectClient $client;
    private ?Secret $cookie = null;
    private ?string $user = null;

    public function __construct()
    {
        $factory = new Psr17Factory();
        $clock = new ManualClock(new DateTimeImmutable('now'));
        $this->fake = new FakeTenant($this->issuer(), $factory, $clock);
        $this->app = new TenantContractClient('web', new Secret(bin2hex(random_bytes(24))));
        $this->fake->addApplication($this->app->id, [self::CALLBACK], $this->app->secret);
        $this->transport = new ClientHttp($this->fake, $factory, $factory);
        $this->client = new DirectClient($this->transport, $clock, new MemoryAuthRequestStorage($clock), $this->issuer(), $this->app->id, self::CALLBACK, $this->app->secret);
    }
    public function issuer(): string
    {
        return 'https://tenant.example';
    }
    public function http(): ClientHttp
    {
        return $this->transport;
    }
    public function client(): TenantContractClient
    {
        return $this->app;
    }
    public function addUser(array $permissions = [], ?string $email = null, bool $emailVerified = true, bool $password = true): string
    {
        $id = bin2hex(random_bytes(16));
        $this->fake->addUser($id, $id, $permissions, email: $email, emailVerified: $emailVerified, hasPassword: $password);
        return $id;
    }
    public function addOrganization(): string
    {
        $id = bin2hex(random_bytes(16));
        $this->fake->addOrganization($id, 'org-' . $id);
        return $id;
    }
    public function addMember(string $organizationId, string $userId, array $permissions = []): void
    {
        $this->fake->addMember($organizationId, $userId, permissions: $permissions);
    }
    public function removeMember(string $organizationId, string $userId): void
    {
        $this->fake->removeMember($organizationId, $userId);
    }
    public function addRole(array $permissions): string
    {
        return $this->fake->defineOrganizationRole('contract-' . bin2hex(random_bytes(8)), $permissions);
    }
    public function deregisterPermission(string $key): void
    {
        $this->fake->deregisterPermission($key);
    }
    public function linkAccount(string $userId, string $provider, ?string $email): string
    {
        return $this->fake->linkAccount($userId, $provider, $email);
    }
    public function grant(CheckResource $resource, string $subjectType, string $subjectId, array $permissions): void
    {
        $this->fake->registerResourceType($resource->type);
        $this->fake->grant($resource, $subjectType, $subjectId, $permissions);
    }
    public function signIn(string $userId, ?string $organizationId = null, bool $sameBrowser = false): TokenBundle
    {
        if (!$sameBrowser) {
            $this->fake->signInAs($userId, $organizationId);
            $this->user = $userId;
            $this->cookie = null;
        } elseif ($this->user !== $userId) {
            throw new LogicException('Unexpected user');
        }
        $start = $this->client->login(new Scope('openid offline_access'), $sameBrowser && $organizationId !== null ? ['organization' => $organizationId] : []);
        $request = new Request('GET', $start->url->expose());
        if ($this->cookie !== null) {
            $request = $request->withHeader('Cookie', $this->cookie->expose());
        }
        $response = $this->fake->sendRequest($request);
        if ($response->hasHeader('Set-Cookie')) {
            $this->cookie = new Secret(explode(';', $response->getHeaderLine('Set-Cookie'), 2)[0]);
        }
        return $this->client->callback($response->getHeaderLine('Location'));
    }
    public function addMachineClient(array $scopes, array $permissions = [], bool $confidential = true): TenantContractClient
    {
        $client = new TenantContractClient(bin2hex(random_bytes(12)), $confidential ? new Secret(bin2hex(random_bytes(24))) : null);
        $this->fake->addClient(new ClientRegistration($client->id, [GrantType::ClientCredentials]), $client->secret, $scopes, $permissions);
        return $client;
    }
    public function cleanup(): void {}
}
