<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\{Secret,Text};
use Udibo\OAuth2\Client\{ClientAuthentication,ClientHttp};

/** Generic OAuth sign-in with application-defined profile mapping and fixed HTTPS endpoints. */
final readonly class OAuth2Provider implements ExternalProviderInterface
{
    private ExternalHttp $transport;
    /** @var list<string> */
    private array $scopes;
    /** @var array<string,string> */
    private array $params;
    /**
     * Supply a transport with redirects disabled and a ten-second deadline.
     * @param \Closure(\stdClass,OAuth2TokenResult):OAuth2ProfileMapping $mapProfile Map UserInfo or, without an endpoint, the sensitive token object.
     * @param list<string> $defaultScopes Connector defaults.
     * @param null|list<string> $scopes Application override, superseded by explicit scopes at start.
     * @param bool $authorizationResponseIssParameterSupported Require iss on every callback.
     * @param array<string,string> $authorizationParams
     * @param ClientAuthentication $tokenEndpointAuthMethod How the client secret reaches the token endpoint. Choose Basic for a provider that reads it only from that header. None is refused.
     */
    public function __construct(private string $id, private string $displayName, private string $authorizationEndpoint, private string $tokenEndpoint, private string $clientId, #[\SensitiveParameter] private Secret $clientSecret, private \Closure $mapProfile, ClientHttp $http, array $defaultScopes = [], private ?string $userInfoEndpoint = null, private ?string $issuer = null, private bool $authorizationResponseIssParameterSupported = false, private bool $usesPkce = false, private string $scopeSeparator = ' ', array $authorizationParams = [], ?array $scopes = null, private ClientAuthentication $tokenEndpointAuthMethod = ClientAuthentication::Post)
    {
        ExternalHttp::method($id, $tokenEndpointAuthMethod, $clientSecret);
        foreach ([$authorizationEndpoint,$tokenEndpoint,$userInfoEndpoint,$issuer] as $url) {
            if ($url !== null) {
                ExternalHttp::endpoint($id, $url);
            }
        }
        if ($id === '' || $clientId === '' || $clientSecret->expose() === '' || ($authorizationResponseIssParameterSupported && $issuer === null)) {
            throw new ExternalAuthError($id, ExternalAuthErrorCode::Configuration);
        }
        $params = [];
        foreach ($authorizationParams as $name => $value) {
            $params[$name] = $value;
        }
        $names = array_keys($params);
        foreach (Text::form((string) parse_url($authorizationEndpoint, PHP_URL_QUERY)) as [$name]) {
            $names[] = $name;
        }
        if (array_intersect($names, ['client_secret','code_verifier','access_token','code_challenge','code_challenge_method','nonce']) !== []) {
            throw new ExternalAuthError($id, ExternalAuthErrorCode::Configuration);
        }
        $this->params = $params;
        $this->scopes = array_map(static fn(string $s): string => $s, $scopes ?? $defaultScopes);
        $this->transport = new ExternalHttp($id, $http);
    }
    /** Name used to bind a callback to this connector. */
    public function id(): string
    {
        return $this->id;
    }
    /** Label shown to the user. */
    public function displayName(): string
    {
        return $this->displayName;
    }
    /** @return list<string> Provider permissions to request by default. */
    public function defaultScopes(): array
    {
        return $this->scopes;
    }
    /** Whether this provider is configured for S256. */
    public function usesPkce(): bool
    {
        return $this->usesPkce;
    }
    /** Generic OAuth does not request an ID token. */
    public function usesNonce(): bool
    {
        return false;
    }
    /** Build a redirect with protocol values taking precedence over extra parameters. */
    public function buildAuthorizationUrl(#[\SensitiveParameter] ExternalAuthorizationUrlInput $request): Secret
    {
        return ExternalHttp::redirect($this->authorizationEndpoint, $this->clientId, $request, $this->params, $this->scopeSeparator);
    }
    /** Check the response issuer before exchanging the code and mapping profile claims. */
    public function fetchProfile(#[\SensitiveParameter] ExternalProfileInput $callback): ExternalProfile
    {
        if (($callback->iss === null ? $this->authorizationResponseIssParameterSupported : $callback->iss !== $this->issuer) || ($this->usesPkce && $callback->codeVerifier === null)) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::InvalidCallback);
        }
        $raw = $this->transport->exchange($this->tokenEndpoint, $callback, $this->clientId, $this->clientSecret, method: $this->tokenEndpointAuthMethod);
        $tokens = new OAuth2TokenResult(new Secret(is_string($raw->access_token) ? $raw->access_token : throw new \LogicException('Expected checked token')), new Secret(json_encode($raw, JSON_THROW_ON_ERROR)));
        $profile = $this->userInfoEndpoint === null ? $raw : $this->transport->json($this->userInfoEndpoint, bearer: $tokens->accessToken);
        if (!$profile instanceof \stdClass) {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::ProviderError, true);
        }
        $mapped = ($this->mapProfile)($profile, $tokens);
        if ($mapped->subject === '') {
            throw new ExternalAuthError($this->id, ExternalAuthErrorCode::ProviderError, true);
        }
        return new ExternalProfile($this->id, $mapped->subject, $mapped->emailVerified, $mapped->email, $mapped->name, $mapped->givenName, $mapped->familyName, $mapped->picture, $this->userInfoEndpoint === null ? new \stdClass() : $profile);
    }
}
