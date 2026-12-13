<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface,ResponseInterface,ResponseFactoryInterface,StreamFactoryInterface,ServerRequestInterface,ServerRequestFactoryInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\{AccessTokenFormat,ClientRegistration,ErrorCode,GrantType,OAuth2Error,Scope,Secret,Text,Token,TokenTypeHint,User};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Resource\ResourceServer;
use Udibo\OAuth2\Server\{AuthorizationServer,AuthorizationCodeGrant,Endpoint,RefreshTokenGrant,ServerServices,SigningKeys};
use Udibo\OAuth2\Store\{MemoryClientService,MemoryTokenStore,MemoryUserService};

/**
 * In-process stand-in for the hosted Udibo service in an application test.
 * Each fixture owns the browser state, clients, account directory and keys.
 * @phpstan-type Profile array{username:string,name:?string,email:?string,emailVerified:bool,hasPassword:bool,permissions:list<string>,metadata:\stdClass}
 * @phpstan-type Org array{id:string,name:string,slug:string,metadata:\stdClass,createdAt:string,updatedAt:string,deletedAt:null}
 * @phpstan-type Membership array{roles:list<string>,permissions:list<string>}
 */
final class FakeTenant implements ClientInterface, RequestHandlerInterface
{
    use TenantAuthorization;
    use TenantOrganizations;
    use TenantAccounts;

    /** @var MemoryUserService<User> */
    private MemoryUserService $directory;
    /** @var MemoryClientService<ClientRegistration,User> */
    private MemoryClientService $clients;
    /** @var MemoryTokenStore<ClientRegistration,User> */
    private MemoryTokenStore $tokens;
    /** @var AuthorizationServer<ClientRegistration,User> */
    private AuthorizationServer $server;
    /** @var ResourceServer<ClientRegistration,User> */
    private ResourceServer $resource;
    /** @var array<string,Profile> */
    private array $users = [];
    /** @var array<string,Org> */
    private array $orgs = [];
    /** @var array<string,array<string,Membership>> */
    private array $members = [];
    /** @var array<string,array{confidential:bool,third:bool,scopes:list<string>,machine:list<string>,audience:string}> */
    private array $apps = [];
    /** @var array<string,true> */
    private array $types = [];
    /** @var array<string,true> */
    private array $removed = [];
    /** @var array<string,array{id:string,slug:string,name:string,permissions:list<string>}> */
    private array $roles = [];
    /** @var list<array{type:string,id:string,holder:string,subject:string,role:string,permissions:list<string>,key:string,roleId:string}> */
    private array $grants = [];
    /** @var array<string,array<string,array<string,string>>> */
    private array $assignments = [];
    private SigningKeys $keys;
    private readonly string $origin;
    private readonly \Random\Randomizer $random;

    /** Supply the issuer used by the application, its PSR-17 factory and a controllable test clock. */
    public function __construct(
        /** Trusted issuer this test client will contact. */
        public readonly string $issuer,
        private readonly ResponseFactoryInterface&StreamFactoryInterface&ServerRequestFactoryInterface $factory,
        private readonly ClockInterface $clock,
        private readonly \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        ClientHttp::endpoint($issuer);
        if (rtrim($issuer, '/') !== $issuer || parse_url($issuer, PHP_URL_PATH) !== null || str_contains($issuer, '?')) {
            throw new \InvalidArgumentException('Expected an issuer origin');
        }
        $this->origin = (string) $factory->createServerRequest('GET', $issuer)->getUri()->withPath('');
        $this->random = new \Random\Randomizer($engine);
        /** @var MemoryUserService<User> $users */
        $users = new MemoryUserService();
        $this->directory = $users;
        /** @var MemoryClientService<ClientRegistration,User> $clients */
        $clients = new MemoryClientService($users);
        $this->clients = $clients;
        $this->tokens = new MemoryTokenStore($clients, $users, $clock);
        $this->keys = new SigningKeys([SigningKey::generate(engine: $engine)]);
        $this->resource = new ResourceServer($this->tokens, $clock, $factory, $factory);
        $endpoints = [];
        foreach ([Endpoint::Authorization,Endpoint::Token,Endpoint::Revocation,Endpoint::Introspection,Endpoint::UserInfo,Endpoint::Jwks] as $endpoint) {
            $endpoints[$endpoint->value] = $issuer . '/api/oauth2' . $endpoint->value;
        }
        $code = new AuthorizationCodeGrant(
            $this->tokens->authorizationCodes(engine: $engine),
            function (ServerRequestInterface $request) use ($users): ?User {
                if ($request->getAttribute(self::class) === false) {
                    throw new OAuth2Error(ErrorCode::InvalidRequest, 'organization is not available');
                }
                return $this->chosen === null ? null : $users->get($this->chosen['user']);
            },
            static fn(): bool => true,
        );
        /** @var RefreshTokenGrant<ClientRegistration,User> $refresh */
        $refresh = new RefreshTokenGrant();
        $services = function (ServerRequestInterface $request) use ($issuer, $clients, $clock, $code, $refresh, $endpoints) {
            $organization = $request->getAttribute(self::class);
            $generator = new TenantGenerator(fn(ClientRegistration $client, ?User $user, \DateTimeImmutable $expiry, ?Scope $scope): Secret => $this->mint($client, $user, $expiry, $scope, is_string($organization) ? $organization : null), $this->engine);
            return new ServerServices(
                $issuer,
                $clients,
                $this->tokens,
                $clock,
                true,
                $code,
                $refresh,
                $generator,
                scopes: new Scope('openid profile email offline_access identity:organizations:read identity:organizations:write'),
                keys: $this->keys,
                canIntrospect: fn(ClientRegistration $client, Token $token): bool => $client->id === $token->client->registration()->id && $this->apps[$client->id]['confidential'],
                introspectionClaims: fn(Token $token): \stdClass => $token->user === null ? new \stdClass() : $this->claims($token->user->id(), $this->signed[$this->digest($token->accessToken->expose())]['org'] ?? null),
                claims: fn(User $user): \stdClass => $this->profile($user->id()),
                endpoints: $endpoints,
            );
        };
        $this->server = new AuthorizationServer($services, $factory, $factory);
    }

    /**
     * Register an interactive client with the default authorization code and refresh grants.
     * @param list<string> $redirectUris
     */
    public function addApplication(string $id, array $redirectUris, #[\SensitiveParameter] ?Secret $secret = null): void
    {
        $this->addClient(new ClientRegistration($id, [GrantType::AuthorizationCode, GrantType::RefreshToken], $redirectUris), $secret);
    }

    /** Register an application. Machine clients must declare their scope ceiling explicitly.
     * @param list<string>|null $scopes
     * @param list<'resource_grants.read'> $machinePermissions
     */
    public function addClient(ClientRegistration $client, #[\SensitiveParameter] ?Secret $secret = null, ?array $scopes = null, array $machinePermissions = [], bool $thirdParty = false, ?string $audience = null): void
    {
        if (($client->allows(GrantType::ClientCredentials) && $scopes === null) || array_diff($machinePermissions, ['resource_grants.read']) !== []) {
            throw new \InvalidArgumentException('Declare allowed scopes and valid machine permissions');
        }
        $scopes = self::strings($scopes ?? []);
        $machinePermissions = self::strings($machinePermissions);
        $this->clients->add($client, $secret);
        foreach ($client->redirectUris as $uri) {
            $origin = self::webOrigin($uri);
            if ($origin !== null) {
                $this->origins[$origin] = true;
            }
        }
        $this->apps[$client->id] = ['confidential' => $secret !== null,'third' => $thirdParty,'scopes' => $scopes,'machine' => $machinePermissions,'audience' => $audience ?? $client->id];
    }

    /** Seed a person and their application permissions.
     * @param list<string> $permissions
     */
    public function addUser(string $id, string $username, array $permissions = [], ?string $name = null, ?string $email = null, bool $emailVerified = true, bool $hasPassword = true, ?\stdClass $userMetadata = null): void
    {
        $permissions = self::strings($permissions);
        $metadata = self::copy($userMetadata ?? new \stdClass());
        $this->directory->add(new User($id, $username), new Secret($this->random->getBytes(32)));
        $this->users[$id] = ['username' => $username,'name' => $name,'email' => $email,'emailVerified' => $emailVerified,'hasPassword' => $hasPassword,'permissions' => $permissions,'metadata' => $metadata];
    }

    /** Seed an organization visible to its members. */
    public function addOrganization(string $id, string $slug, ?string $name = null): void
    {
        if (isset($this->orgs[$id])) {
            throw new \InvalidArgumentException('Organization already registered');
        }
        $now = $this->now();
        $this->orgs[$id] = ['id' => $id,'slug' => $slug,'name' => $name ?? $slug,'metadata' => new \stdClass(),'createdAt' => $now,'updatedAt' => $now,'deletedAt' => null];
    }

    /** Seed a membership with roles and permissions.
     * @param list<string> $roles
     * @param list<string> $permissions
     */
    public function addMember(string $organizationId, string $userId, array $roles = ['member'], array $permissions = []): void
    {
        if (!isset($this->orgs[$organizationId],$this->users[$userId])) {
            throw new \InvalidArgumentException('Unknown organization');
        }
        $this->dropTiers($organizationId, $userId);
        $roles = $roles === [] ? ['member'] : array_values(array_unique($roles));
        foreach ($roles as $role) {
            $this->newTier($organizationId, $userId, $role, null, true);
        }
        $this->members[$organizationId][$userId] = ['roles' => self::strings($roles),'permissions' => self::strings($permissions)];
    }

    /** End membership and remove its application roles. */
    public function removeMember(string $organizationId, string $userId): void
    {
        $this->dropTiers($organizationId, $userId);
        unset($this->members[$organizationId][$userId],$this->assignments[$organizationId][$userId]);
    }

    /** Define an assignable role. Returns the role ID.
     * @param list<string> $permissions
     */
    public function defineOrganizationRole(string $slug, array $permissions = [], ?string $name = null, ?string $id = null): string
    {
        if (in_array($slug, ['owner','admin','member'], true) || array_intersect($permissions, array_keys($this->removed)) !== []) {
            throw new \InvalidArgumentException('Reserved role or unregistered permission');
        }
        foreach ($this->roles as $row) {
            if ($row['slug'] === $slug) {
                $id ??= $row['id'];
                if ($id !== $row['id']) {
                    throw new \InvalidArgumentException('Role already defined under another ID');
                }
            }
        }
        $id ??= $this->id();
        if (isset($this->roles[$id]) && $this->roles[$id]['slug'] !== $slug) {
            throw new \InvalidArgumentException('Duplicate role ID');
        }
        $this->roles[$id] = ['id' => $id,'slug' => $slug,'name' => $name ?? $slug,'permissions' => self::strings($permissions)];
        return $id;
    }

    /** Remove a permission from subsequent checks. */
    public function deregisterPermission(string $key): void
    {
        $this->removed[$key] = true;
    }

    /** Permit resource checks of the specified type. */
    public function registerResourceType(string $type): void
    {
        $this->types[$type] = true;
    }

    /** Share a resource with a person or an organization.
     * @param 'user'|'organization' $subjectType
     * @param list<string> $permissions
     */
    public function grant(\Udibo\OAuth2\Client\CheckResource $resource, string $subjectType, string $subjectId, array $permissions, ?string $role = null): void
    {
        $role ??= trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower(implode('-', $permissions))), '-');
        self::requireSubject($subjectType);
        $role = $role === '' ? 'grant' : $role;
        $roleId = null;
        foreach ($this->roles as $entry) {
            if ($entry['slug'] === $role) {
                $roleId = $entry['id'];
            }
        }
        foreach ($this->grants as $g) {
            if ($g['role'] === $role) {
                $roleId ??= $g['roleId'];
            }
        }
        $this->grants[] = ['type' => $resource->type,'id' => $resource->id,'holder' => $subjectType,'subject' => $subjectId,'permissions' => self::strings($permissions),'role' => $role,'key' => $this->id(),'roleId' => $roleId ?? $this->id()];
    }

    /** @param array<array-key,mixed> $values
     * @return list<string>
     */
    private static function strings(array $values): array
    {
        $result = [];
        foreach ($values as $value) {
            if (!is_string($value)) {
                throw new \InvalidArgumentException('Expected strings');
            }
            $result[] = $value;
        }
        return $result;
    }
    private static function requireSubject(string $subject): void
    {
        if (!in_array($subject, ['user','organization'], true)) {
            throw new \InvalidArgumentException('Unknown grant subject');
        }
    }
    private static function copy(\stdClass $value): \stdClass
    {
        $copy = json_decode(json_encode($value, JSON_THROW_ON_ERROR), flags: JSON_THROW_ON_ERROR);
        return $copy instanceof \stdClass ? $copy : throw new \InvalidArgumentException('Expected JSON object');
    }
    private function id(): string
    {
        return bin2hex($this->random->getBytes(16));
    }
    private function now(): string
    {
        return $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z');
    }
    private function digest(#[\SensitiveParameter]string $value): string
    {
        return hash('sha256', $value);
    }
    /** @param array<array-key,mixed>|\stdClass|null $data */
    private function json(array|\stdClass|null $data, int $status = 200): ResponseInterface
    {
        $response = $this->factory->createResponse($status);
        return $data === null ? $response : $response->withHeader('Content-Type', $status >= 400 ? 'application/problem+json' : 'application/json')->withBody($this->factory->createStream(json_encode($data, JSON_THROW_ON_ERROR)));
    }
    /** @param array<string,mixed> $extra */
    private function problem(int $status, string $detail, array $extra = []): ResponseInterface
    {
        return $this->json(['status' => $status,'detail' => $detail] + $extra, $status);
    }

    /** Send a request to this fixture without opening a socket. */
    public function sendRequest(#[\SensitiveParameter]RequestInterface $request): ResponseInterface
    {
        $uri = $request->getUri();
        if ($uri->getFragment() !== '' || (string) $uri->withPath('')->withQuery('') !== $this->origin) {
            throw new class ('Request is outside the test issuer') extends \RuntimeException implements \Psr\Http\Client\ClientExceptionInterface {};
        }
        $server = $this->factory->createServerRequest($request->getMethod(), $request->getUri())->withBody($request->getBody());
        foreach ($request->getHeaders() as $key => $values) {
            if (strtolower($key) !== 'host') {
                $server = $server->withHeader($key, $values);
            }
        }
        return $this->handle($server);
    }

    /** Handle Udibo API and sign-in requests from the application under test. */
    public function handle(#[\SensitiveParameter]ServerRequestInterface $request): ResponseInterface
    {
        $uri = $request->getUri();
        if ((string) $uri->withPath('')->withQuery('')->withFragment('') !== $this->origin) {
            throw new \InvalidArgumentException('Wrong test issuer');
        }
        $path = $uri->getPath();
        $response = $this->route($request, $path);
        return str_starts_with($path, '/api/organizations') || str_starts_with($path, '/api/account') || $path === '/api/resource-grants' ? $response->withHeader('Cache-Control', 'no-store') : $response;
    }
    private function route(#[\SensitiveParameter]ServerRequestInterface $request, string $path): ResponseInterface
    {
        if (str_starts_with($path, '/api/oauth2/') || str_starts_with($path, '/.well-known/')) {
            return $this->oauth($request, $path);
        }
        try {
            $token = $this->resource->authenticate($request)->token;
        } catch (OAuth2Error $error) {
            return $this->resource->refuse($error);
        }
        $route = $request->getMethod() . ' ' . $path;
        if ($route === 'GET /api/resource-grants') {
            return $this->listGrants($request, $token)->withHeader('Cache-Control', 'no-store');
        }
        if ($token->user === null) {
            return $this->problem(403, 'A machine credential has no self to answer for.', ['reason' => 'machine_token']);
        }
        $user = $token->user->id();
        $key = $this->digest($token->accessToken->expose());
        $org = $this->signed[$key]['org'] ?? null;
        if ($org !== null && !isset($this->members[$org][$user])) {
            $org = null;
        }
        if ($route === 'GET /api/memberships') {
            $list = [];
            foreach ($this->orgs as $entry) {
                $roles = $this->members[$entry['id']][$user]['roles'] ?? [];
                if ($roles !== []) {
                    $list[] = ['org_id' => $entry['id'],'org_slug' => $entry['slug'],'name' => $entry['name'],'roles' => $roles];
                }
            }
            return $this->json(['memberships' => $list,'cursor' => null]);
        }
        $body = json_decode((string) $request->getBody());
        $input = $body instanceof \stdClass ? $body : new \stdClass();
        if ($route === 'POST /api/check' || $route === 'POST /api/check/batch') {
            return $this->check($user, $org, $input, $route === 'POST /api/check/batch');
        }
        if (str_starts_with($path, '/api/organizations')) {
            return $this->organizationApi($request, $user, $input);
        }
        return $this->accountApi($request, $user, $key, $input);
    }
}
