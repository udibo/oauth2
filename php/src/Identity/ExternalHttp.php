<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\{BasicAuth,Pkce,Secret,Text};
use Udibo\OAuth2\Client\{ClientAuthentication,ClientHttp};

/** @internal Bounded requests shared by external provider connectors. */
final readonly class ExternalHttp
{
    public function __construct(private string $provider, private ClientHttp $http) {}
    public static function endpoint(string $provider, string $url): void
    {
        try {
            ClientHttp::endpoint($url);
        } catch (\InvalidArgumentException) {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::Configuration);
        }
    }
    public static function callback(string $provider, string $url): void
    {
        $parts = parse_url($url);
        if (is_array($parts) && isset($parts['host'], $parts['scheme']) && !isset($parts['user']) && !isset($parts['fragment'])
            && strtolower($parts['scheme']) === 'http' && preg_match('/[\x00-\x20\x7f\\\\#]/D', $url) === 0
            && preg_match('/^http:\/\/(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+localhost(?:[:\/?]|$)/iD', $url) === 1) {
            return;
        }
        self::endpoint($provider, $url);
    }
    /** @param array<string,string> $extra */
    public static function redirect(string $url, string $clientId, #[\SensitiveParameter] ExternalAuthorizationUrlInput $request, array $extra = [], string $separator = ' ', bool $github = false): Secret
    {
        [$base,$search] = explode('?', $url, 2) + [1 => ''];
        $params = [];
        foreach (Text::form($search) as [$key,$value]) {
            $params[$key] = $value;
        }
        $params = array_replace($params, $extra, ['response_type' => 'code','client_id' => $clientId,'redirect_uri' => $request->redirectUri,'scope' => implode($separator, $request->scopes),'state' => $request->state->expose()]);
        if ($github) {
            unset($params['response_type']);
        }
        if ($request->codeVerifier !== null) {
            $params['code_challenge'] = Pkce::challenge($request->codeVerifier);
            $params['code_challenge_method'] = 'S256';
        }
        if ($request->prompt !== null && $request->prompt !== '') {
            $params['prompt'] = $request->prompt;
        }
        return new Secret($base . '?' . http_build_query($params, '', '&'));
    }
    /** @param array<string,string>|null $form */
    public function json(string $endpoint, #[\SensitiveParameter] ?array $form = null, #[\SensitiveParameter] ?Secret $bearer = null, string $accept = 'application/json', int $limit = 65536, bool $optional = false, #[\SensitiveParameter] ?Secret $basic = null): mixed
    {
        try {
            $request = $this->http->request($form === null ? 'GET' : 'POST', $endpoint, $form === null ? null : http_build_query($form, '', '&'))->withHeader('Accept', $accept);
            if ($accept === 'application/vnd.github+json' && !$request->hasHeader('User-Agent')) {
                $request = $request->withHeader('User-Agent', 'udibo-oauth2');
            }
            if ($basic !== null) {
                $request = $request->withHeader("Authorization", $basic->expose());
            }
            if ($bearer !== null) {
                if (preg_match('/[\x00-\x1f\x7f]/D', $bearer->expose()) !== 0) {
                    throw new \InvalidArgumentException('Invalid access token');
                }
                $request = $request->withHeader('Authorization', 'Bearer ' . $bearer->expose());
            }
            $response = $this->http->send($request, $limit);
            if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
                if ($optional) {
                    return null;
                }
                throw new \UnexpectedValueException('Provider refused request');
            }
            $body = (string) $response->getBody();
            if (str_starts_with($body, "\xef\xbb\xbf")) {
                $body = substr($body, 3);
            }
            return json_decode($body, depth: 64, flags: JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            throw new ExternalAuthError($this->provider, ExternalAuthErrorCode::ProviderError, true, $form === null ? "Unable to read the provider response. Check the endpoint and transport." : "Token exchange failed. Check the endpoint and application credentials.");
        }
    }
    /** Refuse a method that sends no secret, or one chosen without a secret to send. */
    public static function method(string $provider, ClientAuthentication $method, #[\SensitiveParameter] ?Secret $secret): void
    {
        if ($method === ClientAuthentication::None || $secret === null) {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::Configuration);
        }
    }
    /** @return array{array<string,string>,?Secret} Form fields and the Basic header; without a secret, only the client id. */
    public static function authenticate(ClientAuthentication $method, string $clientId, #[\SensitiveParameter] ?Secret $secret): array
    {
        if ($secret === null) {
            return [['client_id' => $clientId], null];
        }
        return $method === ClientAuthentication::Basic
            ? [[], (new BasicAuth($clientId, $secret))->encode()]
            : [['client_id' => $clientId,'client_secret' => $secret->expose()], null];
    }
    public function exchange(string $endpoint, #[\SensitiveParameter] ExternalProfileInput $callback, string $clientId, #[\SensitiveParameter] ?Secret $secret, string $field = 'access_token', bool $github = false, ClientAuthentication $method = ClientAuthentication::Post): \stdClass
    {
        $body = ['grant_type' => 'authorization_code','code' => $callback->code->expose(),'redirect_uri' => $callback->redirectUri];
        if ($github) {
            unset($body['grant_type']);
        }
        [$credentials, $basic] = self::authenticate($method, $clientId, $secret);
        $body += $credentials;
        if ($callback->codeVerifier !== null) {
            $body['code_verifier'] = $callback->codeVerifier->expose();
        }
        $tokens = $this->json($endpoint, $body, basic: $basic);
        if (!$tokens instanceof \stdClass || isset($tokens->error) || !is_string($tokens->$field ?? null) || $tokens->$field === '' || $tokens->$field === Secret::PLACEHOLDER) {
            throw new ExternalAuthError($this->provider, ExternalAuthErrorCode::ProviderError, true);
        }
        return $tokens;
    }
}
