<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\{ServerRequestInterface,ResponseInterface};
use Udibo\OAuth2\{AuthenticationContext,AuthorizationCode,ClientInterface,ClientRegistration,DefaultTokenPolicy,ErrorCode,GrantType,OAuth2Error,OpaqueTokenGenerator,RefreshToken,Scope,ScopeDecision,Secret,SigningAlgorithm,Token,TokenPolicyInterface,TokenTypeHint,User,UserInterface};
use Udibo\OAuth2\Resource\{DpopVerifier,ResourceServer};
use Udibo\OAuth2\Server\{AuthorizationCodeGrant,AuthorizationServer,RefreshTokenGrant,ServerServices,SigningKeys};
use Udibo\OAuth2\Store\{AuthorizationCodeTokenStoreInterface,Claimed,ClientServiceInterface,Exchanged,MemoryClientService,PdoTokenStore,PdoWindowStore,RefreshTokenStoreInterface,Refused,UserServiceInterface};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/SeededEngine.php';

/** SQLite persists token transactions independently of the seed and clock snapshot. */
final class ServerHarness
{
    private ?SigningKeys $keys = null;
    private ?string $keyDigest = null;

    public function __construct(private PDO $db)
    {
        if ($db->query("SELECT COUNT(*) FROM sqlite_master WHERE name='udibo_tokens'")->fetchColumn() === 0) {
            foreach (['tokens','windows','codes','devices'] as $name) {
                $db->exec(file_get_contents(__DIR__ . "/../schema/$name.sql"));
            }
        }
    }

    public function reset(stdClass $seed): void
    {
        $options = $seed->options ?? new stdClass();
        if (!$options instanceof stdClass || array_diff(array_keys((array) $options), ['drop_actor','device_code_lifetime','require_pkce','faults','dpop','dpop_nonce','resource_indicators','access_token_lifetime','refresh_token_lifetime','refresh_replay_grace']) !== []) {
            throw new InvalidArgumentException('Unsupported seed option');
        }
        if (array_diff(array_keys((array) ($options->faults ?? [])), ['client_lookup','token_lookup','token_policy','can_introspect','introspection_claims','user_claims']) !== []) {
            throw new InvalidArgumentException('Unsupported fault');
        }
        foreach (['udibo_tokens','udibo_codes','udibo_families','udibo_windows','udibo_devices'] as $table) {
            $this->db->exec("DELETE FROM $table");
        }
    }

    public function handle(ServerRequestInterface $request, stdClass $state): ResponseInterface
    {
        $seed = $state->seed;
        $host = $request->getHeaderLine('Host');
        $issuer = $seed->issuer ?? 'http://' . $host;
        $clock = new ManualClock(new DateTimeImmutable('@' . $state->now));
        $factory = new Psr17Factory();
        $engine = isset($seed->random->seed) ? new SeededEngine($state) : new Random\Engine\Secure();
        $fault = static function (string $id) use ($seed): void {
            $spec = $seed->options->faults->$id ?? null;
            if ($spec === null || ($spec->times ?? 1) === 0) {
                return;
            }
            if (($spec->after ?? 0) > 0) {
                --$spec->after;
                return;
            }
            if (isset($spec->times)) {
                --$spec->times;
            }
            if (($spec->plain ?? false) === true) {
                throw new RuntimeException('Fixture failure');
            }
            throw new OAuth2Error(ErrorCode::from($spec->error), headers: (array) ($spec->headers ?? []));
        };
        $users = new FixtureUsers($seed);
        $directory = new MemoryClientService($users);
        $enabled = [];
        foreach ($seed->clients ?? [] as $row) {
            $grants = array_map(GrantType::parse(...), $row->grant_types ?? []);
            foreach ($grants as $grant) {
                $enabled[$grant->value] = true;
            }
            $client = new ClientRegistration(
                $row->id,
                $grants,
                $row->redirect_uris ?? [],
                $row->post_logout_redirect_uris ?? [],
                $row->dpop_bound_access_tokens ?? false,
                isset($row->id_token_signed_response_alg) ? SigningAlgorithm::from($row->id_token_signed_response_alg) : null,
                isset($row->access_token_signed_response_alg) ? SigningAlgorithm::from($row->access_token_signed_response_alg) : null,
                isset($row->access_token_format) ? Udibo\OAuth2\AccessTokenFormat::from($row->access_token_format) : null,
            );
            $directory->add($client, isset($row->secret) ? new Secret($row->secret) : null);
        }
        $clients = new FixtureClients($directory, $fault);
        $tokens = new PdoTokenStore($this->db, $clients, $users, $clock);
        $dpop = ($seed->options->dpop ?? false) ? new DpopVerifier($clock, new PdoWindowStore($this->db, $clock)) : null;
        $path = $request->getUri()->getPath();
        if ($path === '/__resource' || $path === '/__resource/bearer-only') {
            $resource = new ResourceServer($tokens, $clock, $factory, $factory, dpop: $path === '/__resource' ? $dpop : null, origin: $issuer);
            return $resource->process($request, new ResourceHarness());
        }
        $digest = hash('sha256', json_encode($seed->signing_keys ?? []));
        if ($digest !== $this->keyDigest) {
            $this->keys = isset($seed->signing_keys[0]) ? new SigningKeys($seed->signing_keys) : null;
            $this->keyDigest = $digest;
        }
        $actor = static function (?stdClass $value) use (&$actor): ?Udibo\OAuth2\ActorClaim {
            return $value === null ? null : new Udibo\OAuth2\ActorClaim($value->sub ?? '', $value->client_id ?? '', $actor($value->act ?? null));
        };
        $directoryCodes = $tokens->authorizationCodes(engine: $engine);
        $codes = isset($enabled['authorization_code']) ? new AuthorizationCodeGrant(
            ($seed->options->drop_actor ?? null) === 'code' ? new DropActorCodes($directoryCodes) : $directoryCodes,
            static fn() => $users->get($seed->login->user ?? ''),
            static fn() => ($seed->login->approve ?? null) === 'requested',
            $seed->options->require_pkce ?? true,
            static fn() => new AuthenticationContext(new DateTimeImmutable('@' . ($seed->login->auth_time ?? $state->now)), $seed->login->acr ?? null, $seed->login->amr ?? null),
            static fn() => $actor($seed->login->actor ?? null),
        ) : null;
        $scope = isset($seed->scopes) ? new Scope(implode(' ', $seed->scopes)) : null;
        $services = new ServerServices(
            $issuer,
            $clients,
            isset($seed->options->faults->token_lookup) || ($seed->options->drop_actor ?? null) === 'token' ? new FixtureTokens($tokens, $fault, ($seed->options->drop_actor ?? null) === 'token') : $tokens,
            $clock,
            devices: isset($enabled[GrantType::DeviceCode->value]) ? $tokens->devices(lifetimeSeconds: $seed->options->device_code_lifetime ?? 1800, engine: $engine) : null,
            tokenExchange: isset($enabled[GrantType::TokenExchange->value]) ? new Udibo\OAuth2\Server\TokenExchangeGrant() : null,
            legacyPassword: isset($enabled['password']) ? $users : null,
            clientCredentials: isset($enabled['client_credentials']),
            authorizationCode: $codes,
            refreshToken: isset($enabled['refresh_token']) ? new RefreshTokenGrant(replayGraceSeconds: $seed->options->refresh_replay_grace ?? 0) : null,
            generator: $this->keys === null ? new OpaqueTokenGenerator($engine) : new Udibo\OAuth2\Server\JwtTokenGenerator($issuer, $issuer, $this->keys, $clock, Udibo\OAuth2\AccessTokenFormat::Opaque, $engine),
            policy: new FixturePolicy(new DefaultTokenPolicy($clock, $seed->options->access_token_lifetime ?? 3600, $seed->options->refresh_token_lifetime ?? 1209600), $scope, $fault),
            scopes: $scope,
            keys: $this->keys,
            dpop: $dpop,
            canIntrospect: static function () use ($fault) {
                $fault('can_introspect');
                return true;
            },
            introspectionClaims: static function () use ($fault) {
                $fault('introspection_claims');
                return new stdClass();
            },
            claims: static function ($user, $scope) use ($fault, $users) {
                $fault('user_claims');
                return $users->claims($user, $scope);
            },
            endSession: static function () use ($seed) {
                $seed->login = (object) ['user' => null];
            },
            nonce: ($seed->options->dpop_nonce ?? false) ? new FixtureNonce($state, $engine) : null,
            resources: $seed->options->resource_indicators ?? null,
        );
        if ($request->getUri()->getPath() === '/__conformance/device') {
            $input = json_decode((string) $request->getBody());
            $devices = $services->devices;
            $record = $devices?->getByUserCode($input->user_code ?? '');
            if ($request->getMethod() !== 'POST' || $record === null) {
                return $factory->createResponse(400);
            }
            if (($input->approve ?? null) === 'deny') {
                $devices->deny($record->key());
            } else {
                $user = $users->get($input->user ?? $seed->login->user ?? '');
                $scope = ($input->approve ?? null) === 'requested' ? $record->scope : (is_array($input->approve ?? null) ? new Scope(implode(' ', $input->approve)) : false);
                if ($user === null || $scope === false || ($scope !== null && !$scope->satisfiedBy($record->scope))) {
                    return $factory->createResponse(400);
                }
                $devices->approve($record->key(), $user, $scope);
            }
            return $factory->createResponse(204);
        }
        return (new AuthorizationServer($services, $factory, $factory))->handle($request);
    }
}

final readonly class FixtureUsers implements UserServiceInterface
{
    public function __construct(private stdClass $seed) {}
    public function get(string $id): ?UserInterface
    {
        foreach ($this->seed->users ?? [] as $row) {
            if ($row->id === $id) {
                return new User($id, $row->username ?? null);
            }
        }
        return null;
    }
    public function getAuthenticated(string $username, #[SensitiveParameter] string $password): ?UserInterface
    {
        foreach ($this->seed->users ?? [] as $row) {
            if (($row->username ?? null) === $username && isset($row->password) && (new Secret($row->password))->matches($password)) {
                return $this->get($row->id);
            }
        }
        return null;
    }
    public function claims(UserInterface $user, Scope $scope): stdClass
    {
        $out = new stdClass();
        foreach ($this->seed->users ?? [] as $row) {
            if ($row->id === $user->id()) {
                foreach ($row->claims ?? [] as $name => $value) {
                    if ($scope->contains(new Scope(in_array($name, ['email','email_verified'], true) ? 'email' : 'profile'))) {
                        $out->$name = $value;
                    }
                }
            }
        }
        return $out;
    }
}

final readonly class FixtureClients implements ClientServiceInterface
{
    public function __construct(private MemoryClientService $clients, private Closure $fault) {}
    public function get(string $id): ?ClientInterface
    {
        ($this->fault)('client_lookup');
        return $this->clients->get($id);
    }
    public function getAuthenticated(string $id, #[SensitiveParameter] ?string $secret = null): ?ClientInterface
    {
        ($this->fault)('client_lookup');
        return $this->clients->getAuthenticated($id, $secret);
    }
    public function getUser(ClientInterface $client): ?UserInterface
    {
        return $this->clients->getUser($client);
    }
}

final readonly class FixturePolicy implements TokenPolicyInterface
{
    public function __construct(private DefaultTokenPolicy $policy, private ?Scope $scopes, private Closure $fault) {}
    public function acceptedScope(ClientInterface $client, ?UserInterface $user, ?Scope $scope = null): ScopeDecision
    {
        ($this->fault)('token_policy');
        return $this->scopes !== null && $scope !== null && !$this->scopes->contains($scope) ? ScopeDecision::Reject : ScopeDecision::Accept;
    }
    public function accessTokenExpiresAt(ClientInterface $client, ?UserInterface $user, ?Scope $scope = null): DateTimeImmutable
    {
        return $this->policy->accessTokenExpiresAt($client, $user, $scope);
    }
    public function refreshTokenExpiresAt(ClientInterface $client, UserInterface $user, ?Scope $scope = null): DateTimeImmutable
    {
        return $this->policy->refreshTokenExpiresAt($client, $user, $scope);
    }
    public function refreshTokenFamilyExpiresAt(ClientInterface $client, ?UserInterface $user, DateTimeImmutable $familyCreatedAt, ?Scope $scope = null): ?DateTimeImmutable
    {
        return null;
    }
}

final readonly class FixtureTokens implements AuthorizationCodeTokenStoreInterface, RefreshTokenStoreInterface
{
    public function __construct(private PdoTokenStore $store, private Closure $fault, private bool $dropActor) {}
    public function getToken(#[\SensitiveParameter] string $accessToken): ?Token
    {
        ($this->fault)('token_lookup');
        return $this->store->getToken($accessToken);
    }
    public function save(#[\SensitiveParameter] Token $token): Token
    {
        return $this->store->save($token);
    }
    public function saveRefreshToken(#[\SensitiveParameter] RefreshToken $token): RefreshToken
    {
        return $this->store->saveRefreshToken($token);
    }
    public function getRefreshToken(#[\SensitiveParameter] string $refreshToken): ?RefreshToken
    {
        return $this->store->getRefreshToken($refreshToken);
    }
    public function getRevokedRefreshToken(#[\SensitiveParameter] string $refreshToken): ?RefreshToken
    {
        return $this->store->getRevokedRefreshToken($refreshToken);
    }
    public function revoke(#[\SensitiveParameter] string $value, TokenTypeHint $tokenType): bool
    {
        return $this->store->revoke($value, $tokenType);
    }
    public function revokeFamily(string $familyId): bool
    {
        return $this->store->revokeFamily($familyId);
    }
    public function revokeByUser(string $userId): bool
    {
        return $this->store->revokeByUser($userId);
    }
    public function revokeCode(#[\SensitiveParameter] string $code, ?ClientInterface $client = null, #[\SensitiveParameter] ?string $codeVerifierHash = null): bool
    {
        return $this->store->revokeCode($code, $client, $codeVerifierHash);
    }
    public function exchangeCode(#[\SensitiveParameter] string $code, #[\SensitiveParameter] AuthorizationCode $authorizationCode, #[\SensitiveParameter] Token|RefreshToken $token): Exchanged|Claimed|Refused
    {
        if ($this->dropActor && $token instanceof Token) {
            $token = new Token($token->accessToken, $token->client, $token->user, $token->accessTokenExpiresAt, $token->scope);
        }
        return $this->store->exchangeCode($code, $authorizationCode, $token);
    }
    public function rotate(#[\SensitiveParameter] RefreshToken $current, #[\SensitiveParameter] RefreshToken $next): ?RefreshToken
    {
        return $this->store->rotate($current, $next);
    }
    public function hasLiveRefreshToken(string $familyId): bool
    {
        return $this->store->hasLiveRefreshToken($familyId);
    }
    public function isWithinReplayGrace(#[\SensitiveParameter] RefreshToken $tombstone, float $graceSeconds): bool
    {
        return $this->store->isWithinReplayGrace($tombstone, $graceSeconds);
    }
}

final readonly class FixtureNonce implements Udibo\OAuth2\Server\DpopNonceInterface
{
    public function __construct(private stdClass $state, private Random\CryptoSafeEngine $engine) {}
    public function issue(): string
    {
        $nonce = bin2hex((new Random\Randomizer($this->engine))->getBytes(24));
        $this->state->nonce = hash('sha256', $nonce);
        return $nonce;
    }
    public function accepts(#[SensitiveParameter] string $nonce): bool
    {
        return isset($this->state->nonce) && hash_equals($this->state->nonce, hash('sha256', $nonce));
    }
}

final readonly class DropActorCodes implements Udibo\OAuth2\Store\AuthorizationCodeServiceInterface
{
    public function __construct(private Udibo\OAuth2\Store\AuthorizationCodeServiceInterface $store) {}
    public function generateCode(ClientInterface $client, UserInterface $user, ?Scope $scope = null): Secret
    {
        return $this->store->generateCode($client, $user, $scope);
    }
    public function expiresAt(ClientInterface $client, UserInterface $user, ?Scope $scope = null): DateTimeImmutable
    {
        return $this->store->expiresAt($client, $user, $scope);
    }
    public function get(#[SensitiveParameter] string $code): ?AuthorizationCode
    {
        return $this->store->get($code);
    }
    public function save(#[SensitiveParameter] AuthorizationCode $authorizationCode): AuthorizationCode
    {
        $a = $authorizationCode;
        return $this->store->save(new AuthorizationCode($a->code, $a->expiresAt, $a->client, $a->user, $a->scope));
    }
    public function revoke(#[SensitiveParameter] string $code): bool
    {
        return $this->store->revoke($code);
    }
}
