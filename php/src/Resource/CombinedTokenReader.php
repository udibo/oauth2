<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Udibo\OAuth2\{ClientInterface,Secret,Token,UserInterface};
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Store\TokenReaderInterface;

/**
 * Route by JOSE type without ever retrying a rejected JWT through introspection.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements TokenReaderInterface<TClient,TUser>
 */
final readonly class CombinedTokenReader implements TokenReaderInterface
{
    /**
     * @param TokenReaderInterface<TClient,TUser> $jwt RFC 9068 reader.
     * @param TokenReaderInterface<TClient,TUser> $introspection Opaque credential reader.
     */
    public function __construct(private TokenReaderInterface $jwt, private TokenReaderInterface $introspection) {}

    /** @return Token<TClient,TUser>|null Result of the selected reader. */
    public function getToken(#[\SensitiveParameter] string $accessToken): ?Token
    {
        if ($accessToken === '' || $accessToken === Secret::PLACEHOLDER) {
            return null;
        }
        $segments = explode('.', $accessToken, 4);
        if (count($segments) === 3) {
            try {
                $header = json_decode(Jwk::decode($segments[0]), depth: 32, flags: JSON_THROW_ON_ERROR);
            } catch (\InvalidArgumentException|\JsonException) {
                $header = null;
            }
            if ($header instanceof \stdClass && is_string($header->typ ?? null) && in_array(strtolower($header->typ), ['at+jwt','application/at+jwt'], true)) {
                return $this->jwt->getToken($accessToken);
            }
        }
        return $this->introspection->getToken($accessToken);
    }
}
