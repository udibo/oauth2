<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Udibo\OAuth2\{BasicAuth,ClientInterface,ErrorCode,OAuth2Error,Secret,Token,UserInterface};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Store\TokenReaderInterface;

/**
 * RFC 7662 reader for opaque credentials over a trusted PSR-18 connection.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements TokenReaderInterface<TClient,TUser>
 */
final readonly class IntrospectionTokenReader implements TokenReaderInterface
{
    /**
     * Authenticate the resource server with client_secret_basic at the supplied endpoint.
     * @param TokenProjection<TClient,TUser> $projection Application claim mappers.
     */
    public function __construct(private ClientHttp $http, private string $endpoint, #[\SensitiveParameter] private BasicAuth $credentials, private TokenProjection $projection)
    {
        ClientHttp::endpoint($endpoint);
        if ($credentials->clientId === '' || $credentials->secret->expose() === '') {
            throw new \InvalidArgumentException('Expected resource server credentials');
        }
    }

    /** @return Token<TClient,TUser>|null Active access token with verified claims. */
    public function getToken(#[\SensitiveParameter] string $accessToken): ?Token
    {
        if ($accessToken === '' || $accessToken === Secret::PLACEHOLDER) {
            return null;
        }
        try {
            $request = $this->http->request('POST', $this->endpoint, 'token=' . urlencode($accessToken) . '&token_type_hint=access_token')
                ->withHeader('Authorization', $this->credentials->encode()->expose())->withHeader('Accept', 'application/json');
            $claims = ClientHttp::decode($this->http->send($request, ClientHttp::MAX_RESPONSE_BYTES));
        } catch (\Throwable $failure) {
            throw OAuth2Error::upstream(ErrorCode::ServerError, previous: $failure);
        }
        $type = is_string($claims->token_type ?? null) ? strtolower($claims->token_type) : null;
        if (($claims->active ?? null) !== true || !in_array($type, ['dpop','bearer'], true) || ($type === 'dpop' && !isset($claims->cnf))) {
            return null;
        }
        return $this->projection->from($accessToken, $claims, false);
    }
}
