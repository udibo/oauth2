<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{ActorClaim,AuthenticationContext,AuthorizationCode,ErrorCode,OAuth2Error,Pkce,ClientInterface,DefaultTokenPolicy,ExtensionGrant,GrantType,OpaqueTokenGenerator,Scope,Token,TokenGeneratorInterface,TokenPolicyInterface,UserInterface};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Resource\DpopVerifier;
use Udibo\OAuth2\Store\{DeviceAuthorizationServiceInterface,DeviceCodeTokenStoreInterface,UserServiceInterface,AuthorizationCodeTokenStoreInterface,ClientServiceInterface,RefreshTokenStoreInterface,TokenStoreInterface};

/**
 * Services and grant slots validated together before handling a request.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class ServerServices
{
    /** @var list<string> Accepted prompt values in discovery order. */
    public array $promptValuesSupported;
    /** @var list<string> Authentication context references supported at sign-in. */
    public array $acrValuesSupported;
    /** @var list<string>|null Advertised claims, if configured. */
    public ?array $claimsSupported;
    /** @var array<string,string> Public endpoint URLs indexed by Endpoint value. */
    public array $endpoints;
    /** Advertise a local device grant or a supplied device endpoint. */
    public bool $advertiseDeviceAuthorization;
    /** @var list<string>|null Optional fixed allowlist. Omit both this list and the policy to disable resource indicators. */
    public ?array $resources;
    /** @var TokenPolicyInterface<TClient,TUser> Scope and lifetime policy. */
    public TokenPolicyInterface $policy;
    /** @var array<string,ExtensionGrantInterface<TClient,TUser>> Extension grants by exact wire name. */
    public array $extensions;
    /** @var null|(\Closure(string):bool) Wildcard redirects are disabled without a suffix checker. */
    public ?\Closure $isPublicSuffix;

    /**
     * Enable only the grant slots the application serves.
     * @param ClientServiceInterface<TClient,TUser> $clients
     * @param TokenStoreInterface<TClient,TUser> $tokens
     * @param AuthorizationCodeGrant<TClient,TUser>|null $authorizationCode
     * @param RefreshTokenGrant<TClient,TUser>|null $refreshToken
     * @param DeviceAuthorizationServiceInterface<TClient,TUser>|null $devices
     * @param TokenExchangeGrant<TClient,TUser>|null $tokenExchange
     * @param UserServiceInterface<TUser>|null $legacyPassword
     * @param TokenGeneratorInterface<TClient,TUser> $generator
     * @param TokenPolicyInterface<TClient,TUser>|null $policy
     * @param (\Closure(TUser,Scope):\stdClass)|null $claims Scope-filtered profile claims.
     * @param (\Closure(\Psr\Http\Message\ServerRequestInterface,?string):void)|null $endSession Close the authenticated session.
     * @param list<string> $promptValuesSupported
     * @param list<string> $acrValuesSupported
     * @param list<string>|null $claimsSupported
     * @param array<string,string> $endpoints Public URL overrides indexed by Endpoint value.
     * @param ResourcePolicyInterface<TClient,TUser>|null $resourcePolicy
     * @param list<string>|null $resources RFC 8707 audience allowlist.
     * @param list<ExtensionGrantInterface<TClient,TUser>> $extensions
     * @param null|callable(string):bool $isPublicSuffix Enable wildcard redirects with a trusted suffix checker.
     * @param (\Closure(TClient,Token<TClient,TUser>):bool)|null $canIntrospect
     * @param (\Closure(Token<TClient,TUser>):\stdClass)|null $introspectionClaims
     */
    public function __construct(
        /** Canonical issuer URL. */
        public string $issuer,
        /** Application client directory. */
        public ClientServiceInterface $clients,
        /** Atomic credential storage. */
        public TokenStoreInterface $tokens,
        /** Application wall clock. */
        public ClockInterface $clock,
        /** Enable service-to-service credentials. */
        public bool $clientCredentials = false,
        /** Enable interactive code authorization. */
        public ?AuthorizationCodeGrant $authorizationCode = null,
        /** Enable single-use refresh rotation. */
        public ?RefreshTokenGrant $refreshToken = null,
        /** Token generation strategy. */
        public TokenGeneratorInterface $generator = new OpaqueTokenGenerator(),
        ?TokenPolicyInterface $policy = null,
        /** Advertised and permitted scope values. */
        public ?Scope $scopes = null,
        /** OpenID signing and verification keys. */
        public ?SigningKeys $keys = null,
        /** Proof validation with shared replay protection. */
        public ?DpopVerifier $dpop = null,
        array $extensions = [],
        /** Restrict which confidential clients can inspect a token. */
        public ?\Closure $canIntrospect = null,
        /** Additional non-reserved introspection claims. */
        public ?\Closure $introspectionClaims = null,
        /** Profile claims for OpenID tokens and UserInfo. */
        public ?\Closure $claims = null,
        /** End the local session after validating any logout hint. */
        public ?\Closure $endSession = null,
        /** Require a server nonce on token endpoint proofs. */
        public ?DpopNonceInterface $nonce = null,
        ?array $resources = null,
        /** Enable device authorization with this pending request store. */
        public ?DeviceAuthorizationServiceInterface $devices = null,
        /** Public device verification page, defaulting to /device under the issuer. */
        public ?string $verificationUri = null,
        /** Enable the legacy password grant only for existing trusted applications. */
        public ?UserServiceInterface $legacyPassword = null,
        /** Enable delegation between authenticated clients. */
        public ?TokenExchangeGrant $tokenExchange = null,
        array $endpoints = [],
        array $promptValuesSupported = ['none','login','consent'],
        array $acrValuesSupported = [],
        ?array $claimsSupported = null,
        ?callable $isPublicSuffix = null,
        /** Maximum compact ID token length in bytes. */
        public int $maxIdTokenBytes = ClientTokenSizes::DEFAULT_MAX_ID_TOKEN_BYTES,
        /** Dynamic resource authorization in addition to any fixed allowlist. */
        public ?ResourcePolicyInterface $resourcePolicy = null,
    ) {
        if ($maxIdTokenBytes <= 0) {
            throw new \InvalidArgumentException('Expected a positive ID token budget');
        }
        $this->isPublicSuffix = $isPublicSuffix === null ? null : $isPublicSuffix(...);
        ClientHttp::endpoint($issuer);
        if ($verificationUri !== null) {
            ClientHttp::endpoint($verificationUri);
        }
        if (($devices !== null && !$tokens instanceof DeviceCodeTokenStoreInterface) || ($nonce !== null && $dpop === null) || str_contains($issuer, '?') || ($authorizationCode !== null && !$tokens instanceof AuthorizationCodeTokenStoreInterface)
            || ($refreshToken !== null && !$tokens instanceof RefreshTokenStoreInterface)) {
            throw new \InvalidArgumentException('Invalid issuer or missing atomic grant storage');
        }
        $this->promptValuesSupported = self::distinct($promptValuesSupported);
        $this->acrValuesSupported = self::distinct($acrValuesSupported);
        $this->claimsSupported = $claimsSupported === null ? null : array_map(static fn(string $claim): string => $claim, $claimsSupported);
        $urls = [];
        $paths = [];
        $prefix = parse_url($issuer, PHP_URL_PATH);
        $base = rtrim($issuer, '/');
        $pathPrefix = is_string($prefix) ? rtrim($prefix, '/') : '';
        $origin = substr($base, 0, strlen($base) - strlen($pathPrefix));
        foreach (Endpoint::cases() as $endpoint) {
            $suffix = $endpoint->value;
            $url = $endpoints[$suffix] ?? ($endpoint === Endpoint::Metadata
                ? $origin . $suffix . $pathPrefix
                : $base . $suffix);
            ClientHttp::endpoint($url);
            $path = parse_url($url, PHP_URL_PATH);
            if (!is_string($path) || isset($paths[$path]) || str_contains($url, '?')) {
                throw new \InvalidArgumentException('Each endpoint needs a distinct path without a query');
            }
            $urls[$suffix] = $url;
            $paths[$path] = true;
        }
        if (array_diff_key($endpoints, $urls) !== []) {
            throw new \InvalidArgumentException('Unknown endpoint override');
        }
        $this->endpoints = $urls;
        $this->advertiseDeviceAuthorization = $devices !== null || isset($endpoints[Endpoint::DeviceAuthorization->value]);
        $accepted = [];
        foreach ($resources ?? [] as $resource) {
            if (!\Udibo\OAuth2\ResourceIndicator::valid($resource)) {
                throw new \InvalidArgumentException('Invalid resource indicator');
            }
            $accepted[] = $resource;
        }
        $this->resources = $resources === null ? null : $accepted;
        $this->policy = $policy ?? new DefaultTokenPolicy($clock);
        $map = [];
        foreach ($extensions as $grant) {
            $name = $grant->type()->value;
            if (isset($map[$name])) {
                throw new \InvalidArgumentException('Duplicate extension grant');
            }
            $map[$name] = $grant;
        }
        $this->extensions = $map;
    }

    /**
     * @param list<string> $values
     * @return list<string>
     */
    private static function distinct(array $values): array
    {
        $result = [];
        foreach ($values as $name) {
            if (preg_match('/^[\x21-\x7e]+$/D', $name) !== 1) {
                throw new \InvalidArgumentException('Expected a visible ASCII metadata token');
            }
            if (!in_array($name, $result, true)) {
                $result[] = $name;
            }
        }
        return $result;
    }

    /** @return list<string> Registered grants in discovery order. */
    public function grants(): array
    {
        $grants = [];
        if ($this->authorizationCode !== null) {
            $grants[] = GrantType::AuthorizationCode->value;
        }
        if ($this->devices !== null) {
            $grants[] = GrantType::DeviceCode->value;
        }
        if ($this->refreshToken !== null) {
            $grants[] = GrantType::RefreshToken->value;
        }
        if ($this->clientCredentials) {
            $grants[] = GrantType::ClientCredentials->value;
        }
        if ($this->legacyPassword !== null) {
            $grants[] = GrantType::Password->value;
        }
        if ($this->tokenExchange !== null) {
            $grants[] = GrantType::TokenExchange->value;
        }
        return [...$grants,...array_map('strval', array_keys($this->extensions))];
    }

    /** Resolve refresh permission for the named grant using the server clock. */
    public function grantSettings(GrantType|ExtensionGrant $grant): GrantSettings
    {
        $refresh = $this->refreshToken;
        $allowed = $refresh !== null && ($grant === GrantType::RefreshToken || in_array($grant, $refresh->issueFor, true));
        return new GrantSettings($allowed, $this->clock);
    }

    /** Whether this server accepts RFC 8707 indicators on grants supporting them. */
    public function resourceIndicatorsEnabled(): bool
    {
        return $this->resources !== null || $this->resourcePolicy !== null;
    }

    /**
     * @internal
     * @param TClient $client
     * @param TUser|null $user
     */
    public function checkResource(ClientInterface $client, ?UserInterface $user, ?string $resource, ?Scope $scope, GrantType|ExtensionGrant $grantType): void
    {
        if ($resource !== null && !$this->resourceIndicatorsEnabled()) {
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        if ($resource !== null && (!\Udibo\OAuth2\ResourceIndicator::valid($resource) || ($this->resources !== null && !in_array($resource, $this->resources, true)))) {
            throw new OAuth2Error(ErrorCode::InvalidTarget);
        }
        if ($this->resourcePolicy !== null && !$this->resourcePolicy->acceptedResource($client, $user, $resource, $scope, $grantType)) {
            throw new OAuth2Error(ErrorCode::InvalidTarget);
        }
    }

    /**
     * Persist a code for an already approved request. The caller must verify the registered redirect and obtain consent first.
     * @param TClient $client
     * @param TUser $user
     * @return AuthorizationCode<TClient,TUser>
     */
    public function generateAuthorizationCode(
        ClientInterface $client,
        UserInterface $user,
        ?Scope $scope = null,
        ?string $redirectUri = null,
        #[\SensitiveParameter]
        ?string $challenge = null,
        ?string $challengeMethod = null,
        ?string $nonce = null,
        ?AuthenticationContext $authenticationContext = null,
        ?string $resource = null,
        ?ActorClaim $actor = null,
        ?string $dpopJkt = null,
    ): AuthorizationCode {
        $grant = $this->authorizationCode ?? throw new OAuth2Error(ErrorCode::UnsupportedGrantType);
        $codes = $grant->codes;
        if ($dpopJkt !== null && $this->dpop === null) {
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        Parameters::checkDpopJkt($dpopJkt);
        $this->checkResource($client, $user, $resource, $scope, GrantType::AuthorizationCode);
        if ($challenge !== null) {
            $challengeMethod ??= 'S256';
            if ($challengeMethod !== 'S256' || !Pkce::validChallenge($challenge)) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
        } elseif ($grant->requirePkce || $challengeMethod !== null) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        } else {
            // A failed secretless authentication could also mean an unknown client.
            $id = $client->registration()->id;
            if (Exchange::lookup(fn() => $this->clients->get($id))?->registration()->id !== $id) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            Exchange::checkNonceGrant($this, $id, $scope, $nonce);
        }
        if ($actor !== null && $scope !== null) {
            $scope = $scope->difference(new Scope('offline_access'));
        }
        $code = $codes->generateCode($client, $user, $scope);
        if ($code->expose() === '') {
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        $stored = $codes->save(new AuthorizationCode(
            $code,
            $codes->expiresAt($client, $user, $scope),
            $client,
            $user,
            $scope,
            $redirectUri,
            $challenge,
            $challengeMethod,
            $nonce,
            $authenticationContext,
            $resource,
            $actor,
            $dpopJkt,
        ));
        $read = $actor !== null || $resource !== null || $dpopJkt !== null ? $codes->get($code->expose()) : $stored;
        if ($read === null || !Exchange::sameActor($stored->actor, $actor) || !Exchange::sameActor($read->actor, $actor)
            || $stored->dpopJkt !== $dpopJkt || $read->dpopJkt !== $dpopJkt
            || $stored->resource !== $resource || $read->resource !== $resource || !$stored->code->matches($code->expose())) {
            $codes->revoke($code->expose());
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        return $stored;
    }
}
