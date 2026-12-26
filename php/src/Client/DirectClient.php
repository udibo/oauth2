<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;
use Psr\Http\Message\{RequestInterface,ResponseInterface};
use Udibo\OAuth2\{AuthRequestRecord,BasicAuth,ErrorCode,OAuth2Error,Pkce,Scope,Secret,Text,TokenTypeHint};
use Udibo\OAuth2\Store\{AuthRequestStorageInterface,Database};

/**
 * Synchronous OAuth client. Keep pending state scoped to one client and browser session.
 * @example examples/testing.php
 */
final readonly class DirectClient
{
    /** @var non-empty-list<string> */
    private array $idTokenAlgorithms;

    private DiscoveryCacheInterface $cache;
    private ClientAuthentication $authentication;
    private \Random\Randomizer $random;
    private const array OWNED = ['response_type','client_id','redirect_uri','scope','state','code_challenge','code_challenge_method','request','request_uri','nonce'];
    /** @var array<string,string>|null */
    private ?array $endpoints;

    private IdTokenKeyMemo $keyMemo;

    /**
     * Use discovery or supply fixed endpoints for one expected issuer.
     * For a machine client pass null for both requests and redirectUri.
     * Supply only the endpoints you use. A signed ID token always requires JWKS.
     * Use a trusted JWKS cache isolated to this transport policy. Issuer key sets stay fresh for up to one hour.
     * @param \Psr\SimpleCache\CacheInterface|null $jwksCache Issuer key cache. Without it the key set is kept only
     *     in this process, which under PHP-FPM means one fetch per request that verifies a token.
     * @param list<string> $idTokenAlgorithms Local allowlist for ID and logout tokens, intersected with discovery metadata.
     * @param (\Closure(SessionEvent,?TokenBundle,?ErrorCode):void)|null $onEvent Observe successful exchanges, sign-out and token failures.
     * @param array{authorization?:string,token?:string,jwks?:string,revocation?:string,introspection?:string,device_authorization?:string,end_session?:string,userinfo?:string}|null $endpoints
     */
    public function __construct(
        private ClientHttp $http,
        private ClockInterface $clock,
        private ?AuthRequestStorageInterface $requests,
        private string $issuer,
        private string $clientId,
        private ?string $redirectUri,
        #[\SensitiveParameter]
        private ?Secret $clientSecret = null,
        ?ClientAuthentication $authentication = null,
        ?DiscoveryCacheInterface $cache = null,
        ?array $endpoints = null,
        private ?DpopProof $dpop = null,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
        private ?\Psr\SimpleCache\CacheInterface $jwksCache = null,
        private ?\Closure $onEvent = null,
        private ?\Psr\Log\LoggerInterface $logger = null,
        array $idTokenAlgorithms = ['RS256','ES256'],
    ) {
        if (func_num_args() > 16) {
            throw new \ArgumentCountError('DirectClient no longer accepts idTokenKeyMemo. Use jwksCache for shared keys.');
        }
        $this->keyMemo = $cache instanceof BffDiscoveryCache ? $cache->keys : new IdTokenKeyMemo();
        $this->idTokenAlgorithms = \Udibo\OAuth2\Client\IdTokenVerifier::algorithms($idTokenAlgorithms);
        ClientHttp::endpoint($issuer);
        if ($clientId === '' || str_contains($issuer, '?') || ($redirectUri === null) !== ($requests === null)) {
            throw new \InvalidArgumentException('Invalid OAuth client configuration');
        }
        $this->authentication = $authentication ?? ($clientSecret === null ? ClientAuthentication::None : ClientAuthentication::Basic);
        if (($this->authentication === ClientAuthentication::None) !== ($clientSecret === null) || $clientSecret?->expose() === '') {
            throw new \InvalidArgumentException('Client credentials do not match authentication method');
        }
        if ($redirectUri !== null) {
            ClientHttp::endpoint($redirectUri);
            foreach (Text::form(explode('?', $redirectUri, 2)[1] ?? '') as [$name]) {
                if (in_array(strtolower($name), ['code','state','iss','error','error_description','error_uri'], true)) {
                    throw new \InvalidArgumentException('Redirect URI includes a callback field');
                }
            }
        }
        $this->endpoints = self::fixed($endpoints);
        $this->random = new \Random\Randomizer($engine);
        $this->cache = $cache ?? new MemoryDiscoveryCache($clock);
    }

    /**
     * @param array<array-key,string>|null $endpoints
     * @return array<string,string>|null
     */
    private static function fixed(?array $endpoints): ?array
    {
        $fixed = null;
        if ($endpoints !== null) {
            if ($endpoints === []) {
                throw new \InvalidArgumentException('Supply at least one fixed endpoint');
            }
            $fixed = [];
            foreach ($endpoints as $name => $url) {
                if (!in_array($name, ['authorization','token','jwks','revocation','introspection','device_authorization','end_session','userinfo'], true)) {
                    throw new \InvalidArgumentException('Unknown fixed endpoint');
                }
                $fixed[$name] = ClientHttp::endpoint($url);
            }
        }
        return $fixed;
    }

    /** Read validated provider metadata for an issuer configured for discovery. */
    public function discover(): \stdClass
    {
        if ($this->endpoints !== null) {
            throw new \LogicException('Discovery is unavailable with fixed endpoints');
        }
        return $this->metadata();
    }

    /** Whether the configured token endpoint authentication uses a client credential. */
    public function isConfidential(): bool
    {
        return $this->clientSecret !== null;
    }

    /** Whether access tokens are bound to the client's proof key. */
    public function usesDpop(): bool
    {
        return $this->dpop !== null;
    }

    private static function idTokenError(\Throwable $cause): OAuth2Error
    {
        $message = match ($cause->getMessage()) {
            IdTokenVerifier::ISSUER_MISMATCH => IdTokenVerifier::ISSUER_MISMATCH,
            IdTokenVerifier::NOT_YET_VALID => IdTokenVerifier::NOT_YET_VALID,
            default => 'The ID token did not verify.',
        };
        return OAuth2Error::upstream(ErrorCode::ServerError, $message, $cause);
    }

    private function metadata(): \stdClass
    {
        if ($this->endpoints !== null) {
            $doc = (object) ['issuer' => $this->issuer];
            foreach ($this->endpoints as $key => $url) {
                $doc->{$key === 'jwks' ? 'jwks_uri' : $key . '_endpoint'} = $url;
            }
            return $doc;
        }
        $entry = $this->cache->resolve($this->issuer, function (): \stdClass {
            $doc = $this->http->discover($this->issuer);
            $this->checkMetadata($doc);
            return $doc;
        });
        $doc = $entry->metadata();
        $this->checkMetadata($doc);
        return $doc;
    }

    private function checkMetadata(\stdClass $doc): void
    {
        if (($doc->issuer ?? null) !== $this->issuer || (property_exists($doc, 'authorization_response_iss_parameter_supported') && !is_bool($doc->authorization_response_iss_parameter_supported))) {
            throw new \UnexpectedValueException('Invalid authorization server metadata');
        }
        if (property_exists($doc, 'id_token_signing_alg_values_supported')) {
            $algorithms = $doc->id_token_signing_alg_values_supported;
            if (!is_array($algorithms) || count(array_filter($algorithms, 'is_string')) !== count($algorithms)) {
                throw new \UnexpectedValueException('Invalid ID token algorithms');
            }
        }
        foreach (['authorization_endpoint' ,'token_endpoint','jwks_uri','revocation_endpoint','introspection_endpoint','device_authorization_endpoint','end_session_endpoint','userinfo_endpoint'] as $field) {
            if (property_exists($doc, $field)) {
                ClientHttp::endpoint(is_string($doc->$field) ? $doc->$field : throw new \UnexpectedValueException('Invalid endpoint'));
            }
        }
    }

    private function endpoint(string $name): string
    {
        $url = $this->metadata()->$name ?? null;
        return is_string($url) ? ClientHttp::endpoint($url) : throw new \UnexpectedValueException('Missing OAuth endpoint');
    }

    /** @internal Check names before copying server-side login configuration.
     * @param array<array-key,mixed> $extra
     */
    public static function validateExtras(array $extra): void
    {
        foreach ($extra as $key => $value) {
            if (!is_string($key) || !is_string($value) || preg_match('/^[a-zA-Z0-9_-]+$/D', $key) !== 1 || in_array(strtolower($key), self::OWNED, true)) {
                throw new \InvalidArgumentException('Invalid extra authorization parameter');
            }
        }
    }

    /**
     * Start an S256 authorization code flow. Send the URL only to the initiating user.
     * @param array<string,string> $extra Additional authorization parameters.
     * @param string|null $returnTo Opaque continuation. Validate with ReturnTo::safe before redirecting.
     */
    public function login(?Scope $scope = null, array $extra = [], ?string $returnTo = null): LoginRedirect
    {
        if ($this->redirectUri === null || $this->requests === null) {
            throw new \LogicException('Browser login requires a redirect URI and pending request storage');
        }
        self::validateExtras($extra);
        $age = $extra['max_age'] ?? null;
        $url = $this->endpoint('authorization_endpoint');
        [$base,$query] = explode('?', $url, 2) + [1 => ''];
        $state = Pkce::generateVerifier($this->random);
        $verifier = Pkce::generateVerifier($this->random);
        $pairs = [];
        foreach (Text::form($query) as [$key,$value]) {
            if (!in_array(strtolower($key), self::OWNED, true) && !array_key_exists($key, $extra)) {
                if ($key === 'max_age') {
                    if ($age !== null) {
                        throw new \InvalidArgumentException('Repeated max_age');
                    }
                    $age = $value;
                }
                $pairs[] = urlencode($key) . '=' . urlencode($value);
            }
        }
        $maxAge = $age === null || $age === '' ? null : Text::nonNegativeInteger($age) ?? throw new \InvalidArgumentException('Invalid max_age');
        $params = ['response_type' => 'code','client_id' => $this->clientId,'redirect_uri' => $this->redirectUri,
            'state' => $state->expose(),'code_challenge' => Pkce::challenge($verifier),'code_challenge_method' => 'S256'];
        $text = $scope === null ? null : (string) $scope;
        if ($text !== null && $text !== '') {
            $params['scope'] = $text;
        }
        $pairs[] = http_build_query($params + $extra, '', '&', PHP_QUERY_RFC1738);
        $this->requests->set($state->expose(), new AuthRequestRecord($verifier, $this->clock->now(), $returnTo, $text, maxAge: $maxAge));
        return new LoginRedirect(new Secret($base . '?' . implode('&', $pairs)), $state);
    }

    /** Consume a callback state once and exchange its code using the original verifier. */
    public function callback(#[\SensitiveParameter] string $url): TokenBundle
    {
        try {
            $exchange = $this->exchangeAuthorizationCode($url);
            $tokens = $exchange->tokens;
            if (is_int($exchange->maxAge) && $tokens->idToken !== null) {
                $claims = json_decode(\Udibo\OAuth2\Crypto\Jwk::decode(explode('.', $tokens->idToken->expose())[1]), flags: JSON_THROW_ON_ERROR);
                $problem = IdTokenVerifier::ageError($claims instanceof \stdClass ? $claims->auth_time ?? null : null, $exchange->maxAge, $this->clock->now()->getTimestamp());
                if ($problem !== null) {
                    throw OAuth2Error::upstream(ErrorCode::LoginRequired, $problem);
                }
            }
        } catch (\Throwable $error) {
            $this->notify(SessionEvent::Error, error: $error instanceof OAuth2Error ? $error->error : ErrorCode::ServerError);
            throw $error;
        }
        $this->notify(SessionEvent::Authenticated, $tokens);
        return $tokens;
    }

    /** Check RFC 9207 on a raw callback query without consuming pending state. */
    public function verifyAuthorizationResponseIssuer(#[\SensitiveParameter] string $rawQuery): void
    {
        $issuer = null;
        foreach (Text::form($rawQuery) as [$key,$value]) {
            if ($key !== 'iss') {
                continue;
            }
            if ($issuer !== null) {
                throw OAuth2Error::upstream(ErrorCode::InvalidRequest);
            }
            $issuer = $value;
        }
        $this->checkIssuer($issuer);
    }

    private function checkIssuer(?string $issuer): void
    {
        if ($issuer === null) {
            try {
                if (($this->metadata()->authorization_response_iss_parameter_supported ?? false) !== true) {
                    return;
                }
            } catch (OAuth2Error $error) {
                throw OAuth2Error::upstream($error->error === ErrorCode::TemporarilyUnavailable ? ErrorCode::TemporarilyUnavailable : ErrorCode::ServerError);
            }
        }
        if ($issuer !== $this->issuer) {
            throw OAuth2Error::upstream(ErrorCode::InvalidRequest);
        }
    }

    /**
     * Validate a complete callback URL and return its tokens and continuation.
     * The expected issuer and redirect URI are bound to this client.
     * Use only the initiating browser's pending request store.
     */
    public function exchangeAuthorizationCode(
        #[\SensitiveParameter]
        string $url,
        ?AuthRequestStorageInterface $authRequestStorage = null,
    ): ExchangeResult {
        if ($this->redirectUri === null || $this->requests === null) {
            throw new \LogicException('Browser login requires a redirect URI and pending request storage');
        }
        [$base,$query] = explode('?', $url, 2) + [1 => ''];
        [$target,$configured] = explode('?', $this->redirectUri, 2) + [1 => ''];
        if ($base !== $target || str_contains($url, '#') || ($configured !== '' && !str_starts_with($query, $configured . '&'))) {
            throw OAuth2Error::upstream(ErrorCode::InvalidRequest, 'Unexpected callback URI');
        }
        $fields = [];
        foreach (Text::form($query) as [$key,$value]) {
            if (isset($fields[$key])) {
                throw OAuth2Error::upstream(ErrorCode::InvalidRequest, 'Repeated callback field');
            }
            $fields[$key] = $value;
        }
        $state = $fields['state'] ?? '';
        if ($state === '' || $state === Secret::PLACEHOLDER) {
            throw OAuth2Error::upstream(ErrorCode::InvalidRequest, 'Missing callback state');
        }
        $record = ($authRequestStorage ?? $this->requests)->take($state);
        if ($record === null || Database::ms($this->clock->now()) - Database::ms($record->createdAt) > 600000) {
            throw OAuth2Error::upstream(ErrorCode::InvalidGrant);
        }
        $this->checkIssuer($fields['iss'] ?? null);
        if (isset($fields['error'])) {
            $refusal = ErrorCode::tryFrom($fields['error']) ?? ErrorCode::ServerError;
            throw OAuth2Error::upstream($refusal);
        }
        $code = $fields['code'] ?? '';
        if ($code === '' || $code === Secret::PLACEHOLDER) {
            throw OAuth2Error::upstream(ErrorCode::InvalidRequest, 'Missing authorization code');
        }
        [$tokens, $raw] = $this->exchange(['grant_type' => 'authorization_code','code' => $code,'redirect_uri' => $this->redirectUri,'code_verifier' => $record->codeVerifier->expose()], null);
        return new ExchangeResult($tokens, $record->returnTo, $record->maxAge, $record->scopeForwarded, $record->replacesSession, $raw);
    }

    /** Request a machine credential. The application owns the resulting token bundle. */
    public function getClientCredentialsToken(?Scope $scope = null): TokenBundle
    {
        if (!$this->isConfidential()) {
            throw new \LogicException('Client credentials require a confidential client');
        }
        $params = ['grant_type' => 'client_credentials'];
        if ($scope !== null && (string) $scope !== '') {
            $params['scope'] = (string) $scope;
        }
        return $this->token($params);
    }

    /**
     * Exchange a refresh credential without emitting session events or retaining an old refresh token.
     * Pass the originally verified ID token when present to bind a replacement to its issuer and subject.
     */
    public function exchangeRefreshToken(#[\SensitiveParameter] Secret $refreshToken, #[\SensitiveParameter] ?Secret $idToken = null): ExchangeResult
    {
        if ($refreshToken->expose() === '') {
            throw new \InvalidArgumentException('Missing refresh token');
        }
        [$tokens,$raw] = $this->exchange(['grant_type' => 'refresh_token','refresh_token' => $refreshToken->expose()], null, $idToken);
        return new ExchangeResult($tokens, null, \Udibo\OAuth2\Absent::Value, false, null, $raw);
    }

    /** Verify a signed ID token against this issuer, client, clock and trusted signing keys. */
    public function verifyIdToken(#[\SensitiveParameter] Secret $idToken): \stdClass
    {
        try {
            $metadata = $this->metadata();
            if (!is_string($metadata->jwks_uri ?? null)) {
                throw new \UnexpectedValueException('Missing ID token key set');
            }
            /** @var list<string>|null $algorithms */
            $algorithms = $metadata->id_token_signing_alg_values_supported ?? null;
            $verifier = new IdTokenVerifier($this->http, $this->clock, $this->issuer, $this->clientId, $this->jwksCache, $this->idTokenAlgorithms, $this->keyMemo);
            return $verifier->claims($idToken, $metadata->jwks_uri, $algorithms)[0];
        } catch (\Throwable $cause) {
            throw self::idTokenError($cause);
        }
    }

    /** Extract an additional equality constraint from a previously verified token, even after expiry. */
    private function originalSubject(#[\SensitiveParameter] Secret $idToken): string
    {
        $parts = explode('.', $idToken->expose());
        if (count($parts) !== 3) {
            throw new \UnexpectedValueException('Invalid original ID token');
        }
        $claims = json_decode(\Udibo\OAuth2\Crypto\Jwk::decode($parts[1]), depth: 64, flags: JSON_THROW_ON_ERROR);
        if (!$claims instanceof \stdClass || ($claims->iss ?? null) !== $this->issuer || !is_string($claims->sub ?? null) || $claims->sub === '') {
            throw new \UnexpectedValueException('Original ID token has no matching issuer and subject');
        }
        return $claims->sub;
    }

    /** Fetch UserInfo for a current access token. Refresh and persist an expired bundle before calling. */
    public function getUserInfo(#[\SensitiveParameter] TokenBundle $tokens): \stdClass
    {
        $subject = $tokens->subject;
        if ($tokens->idToken !== null) {
            $original = $this->originalSubject($tokens->idToken);
            if ($subject !== null && $original !== $subject) {
                throw OAuth2Error::upstream(ErrorCode::ServerError, 'UserInfo subject mismatch');
            }
            $subject = $original;
        }
        $request = $this->http->request('GET', $this->endpoint('userinfo_endpoint'))->withHeader('Accept', 'application/json');
        $claims = ClientHttp::decode($this->authorized($request, $tokens, limit: ClientHttp::MAX_RESPONSE_BYTES));
        if (!is_string($claims->sub ?? null) || $claims->sub === '' || ($subject !== null && $claims->sub !== $subject)) {
            throw OAuth2Error::upstream(ErrorCode::ServerError, 'UserInfo subject mismatch');
        }
        return $claims;
    }

    /** Refresh a token set, retaining any unrotated refresh credential and binding the verified subject. */
    public function refresh(#[\SensitiveParameter] TokenBundle $tokens, ?Scope $scope = null): TokenBundle
    {
        $refresh = $tokens->refreshToken ?? throw new \LogicException('No refresh token');
        $params = ['grant_type' => 'refresh_token','refresh_token' => $refresh->expose()];
        if ($scope !== null) {
            $params['scope'] = (string) $scope;
        }
        return $this->token($params, $tokens);
    }

    /** Verify a provider logout message. Pass shared replay storage at a receiver to atomically spend the jti. */
    public function verifyLogoutToken(#[\SensitiveParameter] Secret $token, ?\Udibo\OAuth2\Store\ReplayStoreInterface $replay = null): LogoutTokenSubject
    {
        try {
            $metadata = $this->metadata();
            $verifier = new IdTokenVerifier($this->http, $this->clock, $this->issuer, $this->clientId, $this->jwksCache, $this->idTokenAlgorithms, $this->keyMemo);
            /** @var list<string>|null $algorithms */
            $algorithms = $metadata->id_token_signing_alg_values_supported ?? null;
            if (!is_string($metadata->jwks_uri ?? null)) {
                throw new \UnexpectedValueException('Missing logout key source');
            }
            return $verifier->logout($token, $metadata->jwks_uri, $algorithms, $replay);
        } catch (\Throwable $cause) {
            throw OAuth2Error::upstream(ErrorCode::ServerError, 'The logout_token did not verify (OpenID Connect Back-Channel Logout 1.0 section 2.6).', $cause);
        }
    }

    /**
     * End a local session, attempt revocation, and optionally direct the browser to the provider.
     * @param \Closure():void $clearSession Remove the application-owned session and its credentials.
     * @param string|null $returnTo A preconfigured post-logout redirect URI registered at the provider.
     */
    public function logout(#[\SensitiveParameter] ?TokenBundle $tokens, \Closure $clearSession, ?string $returnTo = null): LogoutRedirect
    {
        if ($returnTo !== null) {
            ClientHttp::endpoint($returnTo);
        }
        try {
            try {
                $this->requests?->clear();
            } finally {
                $clearSession();
            }
            $this->notify(SessionEvent::LoggedOut);
        } finally {
            if ($tokens?->refreshToken !== null) {
                try {
                    if (isset($this->metadata()->revocation_endpoint)) {
                        $this->revoke($tokens->refreshToken, TokenTypeHint::RefreshToken);
                    } else {
                        $message = 'Skipped refresh token revocation during sign-out: no revocation endpoint';
                        if ($this->logger === null) {
                            error_log($message);
                        } else {
                            $this->logFailure($message);
                        }
                    }
                } catch (\Throwable) {
                    $this->logFailure('Refresh token revocation failed during sign-out');
                }
            }
        }
        return $this->endSession($tokens?->idToken, $returnTo);
    }

    /** Build an RP-initiated logout URL. A BFF supplies its client id even with an ID token hint. */
    public function endSession(#[\SensitiveParameter] ?Secret $hint, ?string $returnTo = null, bool $includeClientId = false): LogoutRedirect
    {
        if ($returnTo !== null) {
            ClientHttp::endpoint($returnTo);
        }
        try {
            $url = $this->metadata()->end_session_endpoint ?? null;
            if (!is_string($url)) {
                return new LogoutRedirect();
            }
            foreach (Text::form(explode('?', $url, 2)[1] ?? '') as [$field]) {
                if (in_array($field, ['client_id','id_token_hint','post_logout_redirect_uri'], true)) {
                    throw new \UnexpectedValueException('Provider URL contains logout parameters');
                }
            }
            $params = $includeClientId ? ['client_id' => $this->clientId] : [];
            if ($hint !== null) {
                $params['id_token_hint'] = $hint->expose();
            }
            if ($returnTo !== null) {
                $params['post_logout_redirect_uri'] = $returnTo;
            }
            return new LogoutRedirect(new Secret($params === [] ? $url : $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($params, '', '&', PHP_QUERY_RFC3986)));
        } catch (\Throwable) {
            $this->logFailure('Provider logout endpoint unavailable');
            return new LogoutRedirect();
        }
    }

    private function notify(SessionEvent $event, #[\SensitiveParameter] ?TokenBundle $tokens = null, ?ErrorCode $error = null): void
    {
        if ($this->onEvent !== null) {
            try {
                ($this->onEvent)($event, $tokens, $error);
            } catch (\Throwable) {
                $this->logFailure('OAuth session observer failed');
            }
        }
    }

    private function logFailure(string $message): void
    {
        try {
            $this->logger?->warning($message);
        } catch (\Throwable) {
            // A failing logger cannot invalidate a finished session operation.
        }
    }

    /**
     * Inspect a credential with the configured confidential client (RFC 7662).
     * @return \stdClass&object{active: bool} Preserve extension claims as JSON object members.
     */
    public function introspect(#[\SensitiveParameter] Secret $token, ?TokenTypeHint $hint = null): \stdClass
    {
        if ($this->clientSecret === null || $token->expose() === '') {
            throw new \InvalidArgumentException('Introspection requires confidential client authentication and a token');
        }
        $fields = ['token' => $token->expose()];
        if ($hint !== null) {
            $fields['token_type_hint'] = $hint->value;
        }
        try {
            $result = ClientHttp::decode($this->post('introspection_endpoint', $fields));
        } catch (OAuth2Error $error) {
            throw $error->upstream ? $error : OAuth2Error::upstream($error->error);
        } catch (\JsonException|\UnexpectedValueException|\InvalidArgumentException) {
            throw OAuth2Error::upstream(ErrorCode::ServerError);
        } catch (\RuntimeException|\Psr\Http\Client\ClientExceptionInterface) {
            throw OAuth2Error::upstream(ErrorCode::TemporarilyUnavailable);
        }
        if (!is_bool($result->active ?? null)) {
            throw OAuth2Error::upstream(ErrorCode::ServerError);
        }
        /** @var \stdClass&object{active: bool} $result */
        return $result;
    }

    /** Revoke an access or refresh credential. */
    public function revoke(#[\SensitiveParameter] Secret $token, TokenTypeHint $hint): void
    {
        if ($token->expose() === '') {
            throw new \InvalidArgumentException('Empty token');
        }
        $response = $this->post('revocation_endpoint', ['token' => $token->expose(),'token_type_hint' => $hint->value]);
        if (!in_array($response->getStatusCode(), [200,204], true)) {
            ClientHttp::decode($response);
        }
    }

    /** Request a device challenge. */
    public function authorizeDevice(?Scope $scope = null): DevicePrompt
    {
        $form = ['client_id' => $this->clientId];
        if ($scope !== null) {
            $form['scope'] = (string) $scope;
        }
        $data = ClientHttp::decode($this->post('device_authorization_endpoint', $form));
        $interval = property_exists($data, 'interval') ? $data->interval : 5;
        if (!is_int($data->expires_in ?? null) || $data->expires_in < 1 || !is_int($interval) || $interval < 1) {
            throw new \UnexpectedValueException('Invalid device lifetime');
        }
        return new DevicePrompt(
            new Secret(self::field($data, 'device_code')),
            new Secret(self::field($data, 'user_code')),
            ClientHttp::endpoint(self::field($data, 'verification_uri')),
            $data->expires_in,
            $interval,
            property_exists($data, 'verification_uri_complete') ? new Secret(ClientHttp::endpoint(self::field($data, 'verification_uri_complete'))) : null,
        );
    }

    /**
     * Poll until authorization, denial or expiry. Pass the device grant's absolute deadline.
     * @param (\Closure(int):void)|null $waitSeconds Optional cancellable wait in seconds.
     */
    public function pollDeviceToken(#[\SensitiveParameter] Secret $deviceCode, int $intervalSeconds = 5, ?\DateTimeImmutable $expiresAt = null, ?\Closure $waitSeconds = null): TokenBundle
    {
        if ($deviceCode->expose() === '') {
            throw new \InvalidArgumentException('Missing device code');
        }
        $expiresAt ??= $this->clock->now()->modify('+30 minutes');
        $intervalSeconds = max(1, $intervalSeconds);
        $waitSeconds ??= static function (int $seconds): void {
            sleep($seconds);
        };
        while (($remaining = $expiresAt->getTimestamp() - $this->clock->now()->getTimestamp()) > 0) {
            try {
                return $this->token(['grant_type' => 'urn:ietf:params:oauth:grant-type:device_code','device_code' => $deviceCode->expose()]);
            } catch (OAuth2Error $error) {
                if ($error->error === ErrorCode::SlowDown) {
                    $intervalSeconds = min($remaining, $intervalSeconds) + 5;
                } elseif ($error->error !== ErrorCode::AuthorizationPending) {
                    throw $error;
                }
                $waitSeconds(min($remaining, $intervalSeconds));
            }
        }
        throw OAuth2Error::upstream(ErrorCode::InvalidGrant);
    }

    /** @param array<string,string> $fields */
    private function post(string $name, #[\SensitiveParameter] array $fields, bool $retry = true): ResponseInterface
    {
        $url = $this->endpoint($name);
        if ($this->authentication !== ClientAuthentication::Basic) {
            $fields['client_id'] = $this->clientId;
        }
        if ($this->authentication === ClientAuthentication::Post && $this->clientSecret !== null) {
            $fields['client_secret'] = $this->clientSecret->expose();
        }
        $request = $this->http->request('POST', $url, http_build_query($fields, '', '&', PHP_QUERY_RFC1738))->withHeader('Accept', 'application/json');
        if ($this->authentication === ClientAuthentication::Basic && $this->clientSecret !== null) {
            $request = $request->withHeader('Authorization', (new BasicAuth($this->clientId, $this->clientSecret))->encode()->expose());
        }
        if ($this->dpop !== null) {
            $request = $request->withHeader('DPoP', $this->dpop->sign('POST', $url, $this->clock)->expose());
        }
        $response = $this->http->send($request, ClientHttp::MAX_RESPONSE_BYTES);
        $nonce = $response->getHeaderLine('DPoP-Nonce');
        if ($this->dpop !== null && $nonce !== '') {
            $this->dpop->remember($url, $nonce);
            if ($retry && $response->getStatusCode() === 400) {
                try {
                    ClientHttp::decode($response);
                } catch (OAuth2Error $error) {
                    if ($error->error->value !== 'use_dpop_nonce') {
                        throw $error;
                    }
                    return $this->post($name, $fields, false);
                }
            }
        }
        return $response;
    }

    private static function field(#[\SensitiveParameter] \stdClass $data, string $name): string
    {
        $field = $data->$name ?? null;
        if (!is_string($field) || $field === '' || $field === Secret::PLACEHOLDER) {
            throw new \UnexpectedValueException('Invalid response field');
        }
        return $field;
    }

    /** @param array<string,string> $fields */
    private function token(#[\SensitiveParameter] array $fields, #[\SensitiveParameter] ?TokenBundle $prior = null): TokenBundle
    {
        try {
            [$result] = $this->exchange($fields, $prior);
        } catch (\Throwable $cause) {
            $error = $cause instanceof OAuth2Error ? $cause->error : ErrorCode::ServerError;
            if (!in_array($error, [ErrorCode::SlowDown,ErrorCode::AuthorizationPending], true)) {
                $this->notify(SessionEvent::Error, error: $error);
            }
            throw $cause;
        }
        $this->notify($prior === null ? SessionEvent::Authenticated : SessionEvent::TokenRefreshed, $result);
        return $result;
    }

    /** @param array<string,string> $fields
     * @return array{TokenBundle,Secret}
     */
    private function exchange(#[\SensitiveParameter] array $fields, #[\SensitiveParameter] ?TokenBundle $prior, #[\SensitiveParameter] ?Secret $original = null): array
    {
        $response = $this->post('token_endpoint', $fields);
        $raw = new Secret((string) $response->getBody());
        $data = ClientHttp::decode($response, $raw);
        $access = new Secret(self::field($data, 'access_token'));
        $type = $this->dpop === null ? 'Bearer' : 'DPoP';
        if (strcasecmp(self::field($data, 'token_type'), $type) !== 0) {
            throw new \UnexpectedValueException('Unexpected token type or scope');
        }
        $seconds = TokenResponse::validate($data);
        $expires = $seconds === null ? null : Database::instant(Database::ms($this->clock->now()) + $seconds * 1000);
        $refresh = property_exists($data, 'refresh_token') ? new Secret(self::field($data, 'refresh_token')) : $prior?->refreshToken;
        $subject = $prior?->subject;
        $sid = $prior?->providerSession;
        $id = null;
        if (property_exists($data, 'id_token')) {
            try {
                $id = new Secret(self::field($data, 'id_token'));
                $original ??= $prior?->idToken;
                if ($original !== null) {
                    $expected = $this->originalSubject($original);
                    if ($subject !== null && $subject !== $expected) {
                        throw new \UnexpectedValueException('Original subject mismatch');
                    }
                    $subject = $expected;
                }
                $verifier = new IdTokenVerifier($this->http, $this->clock, $this->issuer, $this->clientId, $this->jwksCache, $this->idTokenAlgorithms, $this->keyMemo);
                $metadata = $this->metadata();
                if (!is_string($metadata->jwks_uri ?? null)) {
                    throw new \UnexpectedValueException('Missing ID token key set');
                }
                /** @var list<string>|null $algorithms */
                $algorithms = $metadata->id_token_signing_alg_values_supported ?? null;
                [$subject,$verifiedSid] = $verifier->identity($id, $metadata->jwks_uri, $subject, $algorithms);
                if ($prior === null) {
                    $sid = $verifiedSid;
                }
            } catch (\Throwable $cause) {
                throw self::idTokenError($cause);
            }
        }
        return [new TokenBundle($access, $type, $expires, is_string($data->scope ?? null) ? $data->scope : $prior?->scope, $refresh, $id, $subject, $sid), $raw];
    }

    /** Send a request to a trusted resource, renewing once on expiry or the matching invalid_token challenge. */
    public function request(#[\SensitiveParameter] RequestInterface $request, #[\SensitiveParameter] TokenBundle $tokens): ProtectedResponse
    {
        $expired = $tokens->accessTokenExpiresAt !== null && $tokens->accessTokenExpiresAt <= $this->clock->now();
        ClientHttp::endpoint((string) $request->getUri());
        if (!$expired) {
            $response = $this->authorized($request, $tokens);
            if ($response->getStatusCode() !== 401 || $tokens->refreshToken === null || !$request->getBody()->isSeekable()
                || !Challenge::contains($response->getHeaderLine('WWW-Authenticate'), $tokens->tokenType, 'invalid_token')) {
                return new ProtectedResponse($response, $tokens);
            }
            $request->getBody()->rewind();
        }
        $tokens = $this->refresh($tokens);
        try {
            return new ProtectedResponse($this->authorized($request, $tokens), $tokens);
        } catch (\Throwable) {
            throw new RefreshedRequestException($tokens);
        }
    }

    private function authorized(#[\SensitiveParameter] RequestInterface $request, #[\SensitiveParameter] TokenBundle $tokens, bool $retry = true, ?int $limit = null): ResponseInterface
    {
        $url = (string) $request->getUri();
        if (($tokens->tokenType === 'DPoP') !== ($this->dpop !== null)) {
            throw new \InvalidArgumentException('Mismatched token binding');
        }
        $request = $request->withHeader('Authorization', $tokens->tokenType . ' ' . $tokens->accessToken->expose());
        if ($this->dpop !== null) {
            $request = $request->withHeader('DPoP', $this->dpop->sign($request->getMethod(), $url, $this->clock, $tokens->accessToken)->expose());
        }
        $response = $this->http->send($request, $limit);
        $nonce = $response->getHeaderLine('DPoP-Nonce');
        if ($this->dpop !== null && $nonce !== '') {
            $this->dpop->remember($url, $nonce);
            if ($retry && $response->getStatusCode() === 401 && $request->getBody()->isSeekable()
                && Challenge::contains($response->getHeaderLine('WWW-Authenticate'), 'DPoP', 'use_dpop_nonce')) {
                $request->getBody()->rewind();
                return $this->authorized($request, $tokens, false, $limit);
            }
        }
        return $response;
    }
}
