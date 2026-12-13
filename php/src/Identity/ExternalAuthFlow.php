<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{Pkce,Secret,Text};
use Udibo\OAuth2\Crypto\Jwk;

/** Browser-bound sign-in. Save the transient in the initiating session and consume it on callback. */
final readonly class ExternalAuthFlow
{
    /** Callback window of ten minutes. */
    public const DEFAULT_MAX_TRANSIENT_AGE_MS = 600000;
    /** Bind a configured provider to the application's clock and random source. */
    public function __construct(
        /** Provider used for both steps. */
        public ExternalProviderInterface $provider,
        private ClockInterface $clock,
        private int $maxTransientAgeMs = self::DEFAULT_MAX_TRANSIENT_AGE_MS,
        private \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        if ($maxTransientAgeMs < 1) {
            throw new \InvalidArgumentException('Expected a positive sign-in lifetime');
        }
    }
    /** Build an authorization URL and the state to retain on the server.
     * @param null|list<string> $scopes
     */
    public function start(string $redirectUri, ?array $scopes = null, ?string $prompt = null): ExternalAuthStartResult
    {
        $provider = $this->provider;
        ExternalHttp::endpoint($provider->id(), $redirectUri);
        $random = new \Random\Randomizer($this->engine);
        $state = new Secret(Jwk::encode($random->getBytes(32)));
        $verifier = $provider->usesPkce() ? Pkce::generateVerifier($random) : null;
        $nonce = $provider->usesNonce() ? new Secret(Jwk::encode($random->getBytes(32))) : null;
        $url = $provider->buildAuthorizationUrl(new ExternalAuthorizationUrlInput($redirectUri, $state, $scopes ?? $provider->defaultScopes(), $verifier, $nonce, $prompt));
        return new ExternalAuthStartResult($url, new ExternalAuthTransient($state, $provider->id(), $redirectUri, $this->clock->now(), $verifier, $nonce));
    }
    /** Accept a raw query, a callback URL or a form_post body. Never pass PHP's parsed superglobals. */
    public function finish(#[\SensitiveParameter] string $params, #[\SensitiveParameter] ExternalAuthTransient $transient): ExternalProfile
    {
        $provider = $this->provider->id();
        if ($transient->provider !== $provider || ($this->provider->usesPkce() && $transient->codeVerifier === null) || ($this->provider->usesNonce() && $transient->nonce === null)) {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::Configuration);
        }
        $now = $this->clock->now();
        if ($transient->createdAt > $now || $transient->createdAt <= $now->modify('-' . $this->maxTransientAgeMs . ' milliseconds')) {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::TransientExpired);
        }
        $params = explode('#', $params, 2)[0];
        $params = explode('?', $params, 2)[1] ?? $params;
        $query = [];
        foreach (Text::form($params) as [$name,$value]) {
            if (!in_array($name, ['state','code','error','error_description','iss'], true)) {
                continue;
            }
            if (isset($query[$name])) {
                throw new ExternalAuthError($provider, ExternalAuthErrorCode::InvalidCallback);
            }
            $query[$name] = $value;
        }
        if (($query['state'] ?? '') === '') {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::InvalidCallback);
        }
        if (!$transient->state->matches($query['state'])) {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::StateMismatch);
        }
        if (($query['error'] ?? '') !== '') {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::ProviderError, true);
        }
        if (($query['code'] ?? '') === '' || $query['code'] === Secret::PLACEHOLDER) {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::InvalidCallback);
        }
        return $this->provider->fetchProfile(new ExternalProfileInput(new Secret($query['code']), $transient->redirectUri, $transient->codeVerifier, $transient->nonce, $query['iss'] ?? null));
    }
}
