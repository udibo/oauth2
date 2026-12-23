<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Http\Message\ServerRequestInterface;
use Udibo\OAuth2\{BasicAuth,ClientInterface,ErrorCode,OAuth2Error,Secret,UserInterface};
use Udibo\OAuth2\Client\ClientAuthentication;
use Udibo\OAuth2\Store\ClientServiceInterface;

/**
 * Registered client and the authentication method presented on one request.
 * @template-covariant TClient of ClientInterface
 */
final readonly class AuthenticatedClient
{
    /** @param TClient $client */
    private function __construct(
        /** Application client returned by the directory. */
        public ClientInterface $client,
        /** None denotes a public client, without proof of a secret. */
        public ClientAuthentication $method,
    ) {}

    /**
     * Authenticate a form request using the raw PSR-7 body. Consumes the stream.
     * @template C of ClientInterface
     * @template U of UserInterface
     * @param ClientServiceInterface<C,U> $clients
     * @return self<C>
     */
    public static function fromRequest(#[\SensitiveParameter] ServerRequestInterface $request, ClientServiceInterface $clients, int $maxRequestBodyBytes = 65536): self
    {
        if ($maxRequestBodyBytes <= 0) {
            throw new \InvalidArgumentException('Expected a positive request limit');
        }
        try {
            $fields = Parameters::form($request, $maxRequestBodyBytes, false, true)[0];
        } catch (BodyTooLarge) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        return self::fromFields($request, $fields, $clients);
    }

    /**
     * @internal Reuse the already parsed fields on the server.
     * @template C of ClientInterface
     * @template U of UserInterface
     * @param ClientServiceInterface<C,U> $clients
     * @param array<array-key,string> $fields
     * @return self<C>
     */
    public static function fromFields(#[\SensitiveParameter] ServerRequestInterface $request, #[\SensitiveParameter] array $fields, ClientServiceInterface $clients): self
    {
        $id = $fields['client_id'] ?? '';
        $secret = $fields['client_secret'] ?? null;
        $method = $secret === null ? ClientAuthentication::None : ClientAuthentication::Post;
        $header = $request->getHeaderLine('Authorization');
        $basic = preg_match('/(?:^|,)[ \t]*basic(?:[ \t]|$)/i', $header) === 1;
        $assertion = isset($fields['client_assertion']) || isset($fields['client_assertion_type']);
        if ((int) $basic + (int) ($secret !== null) + (int) $assertion > 1) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        if ($basic) {
            $auth = BasicAuth::parse($header);
            if ($auth === null) {
                throw new OAuth2Error(ErrorCode::InvalidClient);
            }
            if (isset($fields['client_id']) && $id !== $auth->clientId) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $id = $auth->clientId;
            $secret = $auth->secret->expose();
            $method = ClientAuthentication::Basic;
        }
        if ($id === '' || $secret === '' || $secret === Secret::PLACEHOLDER) {
            throw new OAuth2Error(ErrorCode::InvalidClient);
        }
        $client = Exchange::lookup(fn() => $clients->getAuthenticated($id, $secret));
        if ($client === null || $client->registration()->id !== $id) {
            throw new OAuth2Error(ErrorCode::InvalidClient);
        }
        return new self($client, $method);
    }
}
