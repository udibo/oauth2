<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\{Secret,Text};
use Udibo\OAuth2\Client\ClientHttp;

/** Sign in with Apple through a form_post callback and verified RS256 ID token. */
final readonly class AppleProvider implements ExternalProviderInterface
{
    private ExternalIdTokens $tokens;
    private ExternalHttp $transport;
    /** @var \Closure():Secret */
    private \Closure $secrets;
    private string $clientId;
    /** @var list<string> */
    private array $scopes;
    /**
     * Configure a Services ID with the signing key contents from the Apple Developer account.
     * @param null|callable():Secret $clientSecret A signing callback replaces the local key and team identifiers.
     * @param list<string> $scopes Apple profile permissions.
     */
    public function __construct(string $clientId, ClientHttp $http, ClockInterface $clock, ?string $teamId = null, ?string $keyId = null, #[\SensitiveParameter] ?Secret $privateKey = null, #[\SensitiveParameter] ?callable $clientSecret = null, array $scopes = ['name','email'], int $expiresInSeconds = AppleClientSecretFactory::DEFAULT_TTL_SECONDS, int $clockToleranceSeconds = 120, ?CacheInterface $jwksCache = null)
    {
        $this->clientId = Text::trim($clientId);
        $this->transport = new ExternalHttp('apple', $http);
        $this->tokens = new ExternalIdTokens('apple', $this->clientId, $this->transport, $clock, $clockToleranceSeconds, AzpPolicy::Conditional, $jwksCache);
        $source = $clientSecret ?? new AppleClientSecretFactory($teamId ?? '', $keyId ?? '', $this->clientId, $privateKey ?? throw new ExternalAuthError('apple', ExternalAuthErrorCode::Configuration), $clock, $expiresInSeconds);
        $this->secrets = $source(...);
        $this->scopes = array_map(static fn(string $scope): string => $scope, $scopes);
    }
    /** Account provider identifier. */
    public function id(): string
    {
        return 'apple';
    }
    /** Label for the sign-in button. */
    public function displayName(): string
    {
        return 'Apple';
    }
    /** @return list<string> Apple permissions requested by default. */
    public function defaultScopes(): array
    {
        return $this->scopes;
    }
    /** Apple authenticates the web client using a signed JWT. */
    public function usesPkce(): bool
    {
        return false;
    }
    /** Bind the verified identity to the original sign-in. */
    public function usesNonce(): bool
    {
        return true;
    }
    /** Request form_post when asking for profile information. */
    public function buildAuthorizationUrl(#[\SensitiveParameter] ExternalAuthorizationUrlInput $request): Secret
    {
        if ($request->nonce === null) {
            throw new ExternalAuthError('apple', ExternalAuthErrorCode::Configuration);
        }
        $params = ['response_type' => 'code','client_id' => $this->clientId,'redirect_uri' => $request->redirectUri,'scope' => implode(' ', $request->scopes),'state' => $request->state->expose(),'nonce' => $request->nonce->expose()];
        if ($request->scopes !== []) {
            $params['response_mode'] = 'form_post';
        }
        return new Secret(AppleClientSecretFactory::APPLE_AUDIENCE . '/auth/authorize?' . http_build_query($params, '', '&'));
    }
    /** Check the callback issuer, exchange the code and verify the signed identity. */
    public function fetchProfile(#[\SensitiveParameter] ExternalProfileInput $callback): ExternalProfile
    {
        $issuer = AppleClientSecretFactory::APPLE_AUDIENCE;
        if (($callback->iss !== null && $callback->iss !== $issuer) || $callback->nonce === null) {
            throw new ExternalAuthError('apple', ExternalAuthErrorCode::InvalidCallback);
        }
        try {
            $secret = ($this->secrets)();
        } catch (ExternalAuthError $error) {
            throw $error;
        } catch (\Throwable) {
            throw new ExternalAuthError('apple', ExternalAuthErrorCode::Configuration, message: 'The configured Apple signer failed.');
        }
        if ($secret->expose() === '') {
            throw new ExternalAuthError('apple', ExternalAuthErrorCode::Configuration);
        }
        $exchange = new ExternalProfileInput($callback->code, $callback->redirectUri);
        $result = $this->transport->exchange($issuer . '/auth/token', $exchange, $this->clientId, $secret, 'id_token');
        if (!is_string($result->id_token)) {
            throw new ExternalAuthError('apple', ExternalAuthErrorCode::ProviderError, true);
        }
        $claims = $this->tokens->claims(new Secret($result->id_token), $issuer, $issuer . '/auth/keys', $callback->nonce, true);
        if (!is_string($claims->sub)) {
            throw new ExternalAuthError('apple', ExternalAuthErrorCode::ProviderError, true);
        }
        return new ExternalProfile('apple', $claims->sub, in_array($claims->email_verified ?? null, [true,'true'], true), is_string($claims->email ?? null) ? $claims->email : null, raw: $claims);
    }
}
