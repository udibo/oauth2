<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Clock\ClockInterface;
use Psr\Http\Message\{ResponseFactoryInterface,ServerRequestFactoryInterface,StreamFactoryInterface,ServerRequestInterface,ResponseInterface};
use Udibo\OAuth2\{AuthenticationContext,ClientInterface,OpaqueTokenGenerator,Secret,Scope,UserInterface,TokenGeneratorInterface,TokenPolicyInterface};
use Udibo\OAuth2\Server\{AuthenticationOutcome,AuthorizationCodeGrant,AuthorizationServer,Endpoint,RefreshTokenGrant,ServerServices,SigningKeys};
use Udibo\OAuth2\Store\{MemoryClientService,MemoryTokenStore,MemoryUserService};

/**
 * A complete in-memory issuer for application tests. Each instance owns its users and grants.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final class MemoryAuthorizationServer
{
    /** @var MemoryUserService<TUser> User directory for this test. */
    public readonly MemoryUserService $users;
    /** @var MemoryClientService<TClient,TUser> Client directory for this test. */
    public readonly MemoryClientService $clients;
    /** @var MemoryTokenStore<TClient,TUser> Token store shared with resource server tests. */
    public readonly MemoryTokenStore $tokens;
    /** @var ServerServices<TClient,TUser> Grant slots, endpoint URLs and policies. */
    public readonly ServerServices $services;
    /** @var AuthorizationServer<TClient,TUser> PSR-15 handler, with no listening socket. */
    public readonly AuthorizationServer $server;
    /** Use this PSR-18 transport in the application under test. */
    public readonly InProcessIssuer $transport;
    /** @var TUser|null */
    private ?UserInterface $first = null;

    /**
     * Seed directories and enable the code, refresh, device and service grants by default.
     * @param list<array{TUser,Secret}> $users User and password pairs.
     * @param list<array{TClient,1?:?Secret,2?:?string}> $clients Registration, optional secret and optional owner ID.
     * @param array<string,string> $endpoints Absolute URLs keyed by Endpoint values.
     * @param TokenPolicyInterface<TClient,TUser>|null $policy
     * @param TokenGeneratorInterface<TClient,TUser> $generator
     * @param (\Closure(TUser,Scope):\stdClass)|null $claims
     */
    public function __construct(
        private readonly ResponseFactoryInterface&ServerRequestFactoryInterface&StreamFactoryInterface $factory,
        ClockInterface $clock,
        string $issuer = 'http://localhost',
        #[\SensitiveParameter]
        array $users = [],
        #[\SensitiveParameter]
        array $clients = [],
        ?Scope $scopes = null,
        bool $authorizationCode = true,
        bool $refreshToken = true,
        bool $clientCredentials = true,
        bool $deviceCode = true,
        bool $legacyPassword = false,
        array $endpoints = [],
        ?string $verificationUri = null,
        string $realm = 'Service',
        ?TokenPolicyInterface $policy = null,
        TokenGeneratorInterface $generator = new OpaqueTokenGenerator(),
        ?SigningKeys $keys = null,
        ?\Closure $claims = null,
    ) {
        /** @var MemoryUserService<TUser> $directory */
        $directory = new MemoryUserService();
        $this->users = $directory;
        /** @var MemoryClientService<TClient,TUser> $registrations */
        $registrations = new MemoryClientService($directory);
        $this->clients = $registrations;
        foreach ($users as [$user,$password]) {
            $this->addUser($user, $password);
        }
        foreach ($clients as $seed) {
            $this->clients->add($seed[0], $seed[1] ?? null, $seed[2] ?? null);
        }
        $this->tokens = new MemoryTokenStore($registrations, $directory, $clock);
        foreach ([Endpoint::Token,Endpoint::Authorization,Endpoint::Introspection,Endpoint::Revocation,Endpoint::DeviceAuthorization] as $endpoint) {
            if ($endpoint === Endpoint::DeviceAuthorization && !$deviceCode) {
                continue;
            }
            $endpoints[$endpoint->value] ??= rtrim($issuer, '/') . '/oauth2' . $endpoint->value;
        }
        // Match the issuer-relative discovery URL used by DirectClient, including path issuers.
        $endpoints[Endpoint::Metadata->value] ??= rtrim($issuer, '/') . Endpoint::Metadata->value;
        $code = $authorizationCode ? new AuthorizationCodeGrant(
            $this->tokens->authorizationCodes(),
            function (ServerRequestInterface $request): ?UserInterface {
                $id = $request->getAttribute(self::class);
                return is_string($id) ? $this->users->get($id) : null;
            },
            static fn(ServerRequestInterface $request): bool => $request->getAttribute('approved') === true,
            authentication: static function (ServerRequestInterface $request) use ($clock): AuthenticationContext|AuthenticationOutcome {
                $outcome = $request->getAttribute(AuthenticationOutcome::class);
                return $outcome instanceof AuthenticationOutcome ? $outcome : new AuthenticationContext($clock->now());
            },
        ) : null;
        /** @var RefreshTokenGrant<TClient,TUser> $rotation */
        $rotation = new RefreshTokenGrant();
        $this->services = new ServerServices($issuer, $registrations, $this->tokens, $clock, $clientCredentials, $code, $refreshToken ? $rotation : null, $generator, $policy, $scopes, $keys, claims: $claims, devices: $deviceCode ? $this->tokens->devices() : null, verificationUri: $verificationUri, legacyPassword: $legacyPassword ? $directory : null, endpoints: $endpoints);
        $this->server = new AuthorizationServer($this->services, $factory, $factory, $realm);
        $this->transport = new InProcessIssuer($issuer, $this->server, $factory, $this->services->endpoints);
    }
    /**
     * Add a login. The first one becomes the default for authorize().
     * @param TUser $user
     */
    public function addUser(UserInterface $user, #[\SensitiveParameter] Secret $password): void
    {
        $this->users->add($user, $password);
        $this->first ??= $user;
    }
    /**
     * Sign in as a seeded user and return the real authorization response.
     * @param TUser|null $user
     */
    public function authorize(#[\SensitiveParameter] Secret $url, ?UserInterface $user = null, bool $approve = true, ?AuthenticationOutcome $authentication = null): ResponseInterface
    {
        $actor = $user ?? $this->first ?? throw new \LogicException('Seed a user before authorizing');
        $request = $this->factory->createServerRequest('GET', $url->expose());
        $expected = $this->factory->createServerRequest('GET', $this->services->endpoints[Endpoint::Authorization->value]);
        if ((string) $request->getUri()->withQuery('') !== (string) $expected->getUri()) {
            throw new \InvalidArgumentException('Unexpected authorization URL');
        }
        return $this->server->handle($request->withAttribute(self::class, $actor->id())->withAttribute('approved', $approve)->withAttribute(AuthenticationOutcome::class, $authentication));
    }
}
