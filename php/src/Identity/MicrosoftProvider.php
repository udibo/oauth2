<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Client\{ClientHttp,DiscoveryCacheInterface,MemoryDiscoveryCache};
use Udibo\OAuth2\Crypto\Jwk;

/** Microsoft sign-in. Bind accounts to the subject, never to email. */
final readonly class MicrosoftProvider implements ExternalProviderInterface
{
    /** @internal Shared metadata and signing keys use this literal template. */
    public const TEMPLATE = 'https://login.microsoftonline.com/{tenantid}/v2.0';
    private const GUID = '/\A[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z/';
    private const ID = 'microsoft';
    private string $audience;
    private string $authority;
    private DiscoveryCacheInterface $discovery;
    private ExternalIdTokens $tokens;
    private ExternalHttp $transport;
    /** @var list<string> */
    private array $scopes;
    /**
     * Use common, organizations or a directory GUID as the audience. Disable redirects on the HTTP transport.
     * @param list<string> $scopes Permissions to request unless overridden at start.
     */
    public function __construct(
        string $audience,
        private string $clientId,
        ClientHttp $http,
        ClockInterface $clock,
        #[\SensitiveParameter]
        private Secret $clientSecret,
        array $scopes = ['openid','email','profile'],
        int $clockToleranceSeconds = 120,
        ?DiscoveryCacheInterface $discoveryCache = null,
        ?CacheInterface $jwksCache = null,
    ) {
        if ($clientSecret->expose() === '' || (!in_array($audience, ['common','organizations'], true) && preg_match(self::GUID, $audience) !== 1)) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration);
        }
        $this->audience = strtolower($audience);
        $this->authority = "https://login.microsoftonline.com/{$this->audience}/v2.0";
        $this->scopes = array_map(static fn(string $s): string => $s, $scopes);
        $this->discovery = $discoveryCache ?? new MemoryDiscoveryCache($clock);
        $this->transport = new ExternalHttp(self::ID, $http);
        $this->tokens = new ExternalIdTokens(self::ID, $clientId, $this->transport, $clock, $clockToleranceSeconds, AzpPolicy::Conditional, $jwksCache);
    }
    /** Stable account binding name. */
    public function id(): string
    {
        return self::ID;
    }
    /** Display label for this issuer. */
    public function displayName(): string
    {
        return 'Microsoft';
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
    /** @internal Resolve a signed directory ID without changing its case. */
    public static function issuerFor(mixed $tid): string
    {
        if (!is_string($tid) || preg_match(self::GUID, $tid) !== 1) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::ProviderError, true);
        }
        return "https://login.microsoftonline.com/$tid/v2.0";
    }
    private function allows(string $tid): bool
    {
        return match ($this->audience) {
            'common' => true,
            'organizations' => strtolower($tid) !== '9188040d-6c67-4c5b-b112-36a304b66dad',
            default => strtolower($tid) === $this->audience,
        };
    }
    private function accepts(string $issuer): bool
    {
        $tid = explode('/', $issuer, 5)[3] ?? '';
        return preg_match(self::GUID, $tid) === 1 && $this->allows($tid) && self::issuerFor($tid) === $issuer;
    }
    private function validate(\stdClass $doc): void
    {
        $expected = preg_match(self::GUID, $this->audience) === 1 ? $this->authority : self::TEMPLATE;
        if (($doc->issuer ?? null) !== $expected) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration, true);
        }
        foreach (['authorization_endpoint','token_endpoint','jwks_uri'] as $field) {
            if (!is_string($doc->$field ?? null) || !str_starts_with($doc->$field, 'https://')) {
                throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration, true);
            }
            ExternalHttp::endpoint(self::ID, $doc->$field);
        }
    }
    private function metadata(): \stdClass
    {
        try {
            $entry = $this->discovery->resolve($this->authority . '#microsoft', function (): \stdClass {
                $doc = $this->transport->json($this->authority . '/.well-known/openid-configuration');
                if (!$doc instanceof \stdClass) {
                    throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration, true);
                }
                $this->validate($doc);
                // Discovery caches bind the outer issuer to the cache key. Keep the
                // original document intact and revalidate it on every read.
                return (object) ['issuer' => $this->authority . '#microsoft','document' => $doc];
            });
            $doc = $entry->metadata()->document ?? null;
            if (!$doc instanceof \stdClass) {
                throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration, true);
            }
            $this->validate($doc);
            return $doc;
        } catch (\Throwable) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration, true, 'Check the discovery document and its issuer and endpoints.');
        }
    }
    private function field(\stdClass $metadata, string $name): string
    {
        return is_string($metadata->$name ?? null) ? $metadata->$name : throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration, true);
    }
    /** Discover the authorization endpoint and bind the request to the browser. */
    public function buildAuthorizationUrl(#[\SensitiveParameter] ExternalAuthorizationUrlInput $request): Secret
    {
        if ($request->codeVerifier === null || $request->nonce === null) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::Configuration);
        }
        $endpoint = $this->field($this->metadata(), 'authorization_endpoint');
        return ExternalHttp::redirect($endpoint, $this->clientId, $request, ['nonce' => $request->nonce->expose()]);
    }
    /** Redeem the callback, bind the verified ID token to the callback directory. */
    public function fetchProfile(#[\SensitiveParameter] ExternalProfileInput $callback): ExternalProfile
    {
        $meta = $this->metadata();
        if (($callback->iss === null ? ($meta->authorization_response_iss_parameter_supported ?? false) === true : !$this->accepts($callback->iss)) || $callback->codeVerifier === null || $callback->nonce === null) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::InvalidCallback);
        }
        $form = ['grant_type' => 'authorization_code','code' => $callback->code->expose(),'redirect_uri' => $callback->redirectUri,'code_verifier' => $callback->codeVerifier->expose()];
        $form['client_id'] = $this->clientId;
        $form['client_secret'] = $this->clientSecret->expose();
        $result = $this->transport->json($this->field($meta, 'token_endpoint'), $form);
        if (!$result instanceof \stdClass || property_exists($result, 'error') || !is_string($result->id_token ?? null) || $result->id_token === '' || $result->id_token === Secret::PLACEHOLDER) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::ProviderError, true);
        }
        $claims = $this->tokens->claims(new Secret($result->id_token), $this->authority . '#microsoft', $this->field($meta, 'jwks_uri'), $callback->nonce, microsoft: true);
        if (!is_string($claims->tid) || !$this->allows($claims->tid)) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::ProviderError, true);
        }
        if ($callback->iss !== null && $claims->iss !== $callback->iss) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::InvalidCallback);
        }
        if (property_exists($claims, 'at_hash') && (!is_string($claims->at_hash) || !is_string($result->access_token ?? null)
            || $result->access_token === '' || $result->access_token === Secret::PLACEHOLDER
            || !hash_equals(Jwk::encode(substr(hash('sha256', $result->access_token, true), 0, 16)), $claims->at_hash))) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::ProviderError, true);
        }
        if (!is_string($claims->oid ?? null) || preg_match(self::GUID, $claims->oid) !== 1) {
            throw new ExternalAuthError(self::ID, ExternalAuthErrorCode::ProviderError, true);
        }
        $text = static fn(string $name): ?string => is_string($claims->$name ?? null) && $claims->$name !== '' ? $claims->$name : null;
        return new ExternalProfile(self::ID, strtolower($claims->tid . ':' . $claims->oid), false, $text('email'), $text('name'), $text('given_name'), $text('family_name'), null, $claims);
    }
}
