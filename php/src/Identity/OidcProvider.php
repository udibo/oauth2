<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Client\{ClientAuthentication,ClientHttp,TokenResponse,DiscoveryCacheInterface,MemoryDiscoveryCache};
use Udibo\OAuth2\Crypto\Jwk;

/** External OpenID Connect sign-in with discovery, PKCE, a nonce and verified ID tokens. */
final readonly class OidcProvider implements ExternalProviderInterface
{
    private DiscoveryCacheInterface $discovery;
    private ExternalIdTokens $tokens;
    private ExternalHttp $transport;
    /** @var list<string> */
    private array $scopes;
    /**
     * Use a trusted issuer and caches isolated to the same network policy. Disable redirects on the HTTP transport.
     * @param list<string> $scopes Permissions to request unless overridden at start.
     * @param null|ClientAuthentication $tokenEndpointAuthMethod How the client secret reaches the token endpoint, Basic by default. Choose Post for a provider that refuses Basic. It needs a client secret, and None is refused.
     */
    public function __construct(
        private string $issuer,
        private string $clientId,
        private ClientHttp $http,
        ClockInterface $clock,
        #[\SensitiveParameter]
        private ?Secret $clientSecret = null,
        private string $id = 'oidc',
        private string $displayName = 'OpenID Connect',
        array $scopes = ['openid','email','profile'],
        AzpPolicy $azp = AzpPolicy::Conditional,
        int $clockToleranceSeconds = 120,
        ?DiscoveryCacheInterface $discoveryCache = null,
        ?CacheInterface $jwksCache = null,
        private ?ClientAuthentication $tokenEndpointAuthMethod = null,
    ) {
        if ($tokenEndpointAuthMethod !== null) {
            ExternalHttp::method($id, $tokenEndpointAuthMethod, $clientSecret);
        }
        ExternalHttp::endpoint($id, $issuer);
        if (str_contains($issuer, '?') || $id === '' || $clientSecret?->expose() === '') {
            throw new ExternalAuthError($id, ExternalAuthErrorCode::Configuration);
        }
        $this->scopes = array_map(static fn(string $s): string => $s, $scopes);
        $this->discovery = $discoveryCache ?? new MemoryDiscoveryCache($clock);
        $this->transport = new ExternalHttp($id, $http);
        $this->tokens = new ExternalIdTokens($id, $clientId, $this->transport, $clock, $clockToleranceSeconds, $azp, $jwksCache);
    }
    /** Stable account binding name. */
    public function id(): string
    {
        return $this->id;
    }
    /** Display label for this issuer. */
    public function displayName(): string
    {
        return $this->displayName;
    }
    /** @return list<string> Default requested permissions. */
    public function defaultScopes(): array
    {
        return $this->scopes;
    }
    /** Always bind the authorization code to a PKCE challenge. */
    public function usesPkce(): bool
    {
        return true;
    }
    /** Always bind the ID token to this browser's pending sign-in. */
    public function usesNonce(): bool
    {
        return true;
    }
    private function validate(\stdClass $doc): void
    {
        if (!is_string($doc->issuer ?? null) || rtrim($doc->issuer, '/') !== rtrim($this->issuer, '/')
            || (property_exists($doc, 'authorization_response_iss_parameter_supported') && !is_bool($doc->authorization_response_iss_parameter_supported))) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::Configuration, true);
        }
        foreach (['authorization_endpoint','token_endpoint','userinfo_endpoint','jwks_uri'] as $field) {
            if (!property_exists($doc, $field)) {
                continue;
            }
            if (!is_string($doc->$field)) {
                throw new ExternalAuthError($this->id, ExternalAuthErrorCode::Configuration, true);
            }
            ExternalHttp::endpoint($this->id, $doc->$field);
        }
    }
    private function metadata(): \stdClass
    {
        try {
            $entry = $this->discovery->resolve($this->issuer, function (): \stdClass {
                $doc = $this->http->discover($this->issuer);
                $this->validate($doc);
                return $doc;
            });
            $doc = $entry->metadata();
            $this->validate($doc);
            return $doc;
        } catch (\Throwable) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::Configuration, true, 'Check the discovery document and its issuer and endpoints.');
        }
    }
    private function field(\stdClass $metadata, string $name): string
    {
        return is_string($metadata->$name ?? null) ? $metadata->$name : throw new ExternalAuthError($this->id, ExternalAuthErrorCode::Configuration, true);
    }
    /** Discover the authorization endpoint and bind the request to the browser. */
    public function buildAuthorizationUrl(#[\SensitiveParameter] ExternalAuthorizationUrlInput $request): Secret
    {
        if ($request->codeVerifier === null || $request->nonce === null) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::Configuration);
        }
        $endpoint = $this->field($this->metadata(), 'authorization_endpoint');
        return ExternalHttp::redirect($endpoint, $this->clientId, $request, ['nonce' => $request->nonce->expose()]);
    }
    /** Redeem the callback, validate its ID token and retrieve optional UserInfo. */
    public function fetchProfile(#[\SensitiveParameter] ExternalProfileInput $callback): ExternalProfile
    {
        $meta = $this->metadata();
        $issuer = $this->field($meta, 'issuer');
        if (($callback->iss === null ? ($meta->authorization_response_iss_parameter_supported ?? false) === true : $callback->iss !== $issuer) || $callback->codeVerifier === null || $callback->nonce === null) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::InvalidCallback);
        }
        $form = ['grant_type' => 'authorization_code','code' => $callback->code->expose(),'redirect_uri' => $callback->redirectUri,'code_verifier' => $callback->codeVerifier->expose()];
        [$credentials, $auth] = ExternalHttp::authenticate($this->tokenEndpointAuthMethod ?? ClientAuthentication::Basic, $this->clientId, $this->clientSecret);
        $result = $this->transport->json($this->field($meta, 'token_endpoint'), $form + $credentials, basic: $auth);
        if (!$result instanceof \stdClass || property_exists($result, 'error') || !is_string($result->id_token ?? null) || $result->id_token === '' || $result->id_token === Secret::PLACEHOLDER
            || !is_string($result->access_token ?? null) || $result->access_token === '' || $result->access_token === Secret::PLACEHOLDER
            || (property_exists($result, 'token_type') && (!is_string($result->token_type) || strcasecmp($result->token_type, 'Bearer') !== 0))) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::ProviderError, true);
        }
        try {
            TokenResponse::validate($result);
        } catch (\UnexpectedValueException) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::ProviderError, true);
        }
        $claims = $this->tokens->claims(new Secret($result->id_token), $issuer, $this->field($meta, 'jwks_uri'), $callback->nonce);
        if (property_exists($claims, 'at_hash') && (!is_string($claims->at_hash) || !hash_equals(Jwk::encode(substr(hash('sha256', $result->access_token, true), 0, 16)), $claims->at_hash))) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::ProviderError, true);
        }
        if (is_string($meta->userinfo_endpoint ?? null)) {
            $this->merge($claims, $meta->userinfo_endpoint, new Secret($result->access_token));
        }
        $text = static fn(string $name): ?string => is_string($claims->$name ?? null) ? $claims->$name : null;
        return new ExternalProfile($this->id, $text('sub') ?? throw new \LogicException('Missing verified subject'), ($claims->email_verified ?? null) === true, $text('email'), $text('name'), $text('given_name'), $text('family_name'), $text('picture'), $claims);
    }
    private function merge(#[\SensitiveParameter] \stdClass $claims, string $endpoint, #[\SensitiveParameter] Secret $access): void
    {
        try {
            $info = $this->transport->json($endpoint, bearer: $access);
        } catch (ExternalAuthError) {
            return;
        }
        if (!$info instanceof \stdClass) {
            return;
        }
        if (($info->sub ?? null) !== $claims->sub) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::ProviderError, true);
        }
        foreach ((array) $info as $name => $value) {
            if (!in_array($name, ['iss','aud','azp','exp','iat','nbf','nonce','sub','at_hash','auth_time','acr','amr','sid','events','c_hash','s_hash','jti','cnf','sub_jwk','__proto__','constructor','prototype','email','email_verified'], true)) {
                $claims->$name = $value;
            }
        }
        if (is_string($info->email ?? null) && $info->email !== '') {
            if (property_exists($info, 'email_verified')) {
                $claims->email_verified = $info->email_verified;
            } elseif ($info->email !== ($claims->email ?? null)) {
                unset($claims->email_verified);
            }
            $claims->email = $info->email;
        }
    }
}
