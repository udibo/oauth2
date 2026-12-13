<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, Token, UserInterface};
use Udibo\OAuth2\Store\TokenReaderInterface;

/**
 * Project a known token through a reader. Use fresh fixtures for each test.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait TokenReaderContract
{
    /** @return TokenReaderInterface<TClient,TUser> Configured reader. */
    abstract protected function reader(): TokenReaderInterface;

    /** @return Token<TClient,TUser> Issue a readable token with a user, scope and expiry. */
    abstract protected function readableToken(): Token;

    /** [contract:token-reader/echoes-back-access-token-was] */
    public function testReaderEcho(): void
    {
        $value = $this->readableToken()->accessToken->expose();
        self::assertTrue($this->reader()->getToken($value)?->accessToken->matches($value));
    }

    /** [contract:token-reader/projects-client-token-was-issued] */
    public function testReaderClient(): void
    {
        $token = $this->readableToken();
        self::assertSame($token->client->registration()->id, $this->reader()->getToken($token->accessToken->expose())?->client->registration()->id);
    }

    /** [contract:token-reader/projects-user-token-was-issued] */
    public function testReaderUser(): void
    {
        $token = $this->readableToken();
        self::assertNotNull($token->user);
        self::assertSame($token->user->id(), $this->reader()->getToken($token->accessToken->expose())?->user?->id());
    }

    /** [contract:token-reader/exposes-granted-scope] */
    public function testReaderScope(): void
    {
        $token = $this->readableToken();
        self::assertNotNull($token->scope);
        self::assertEquals($token->scope, $this->reader()->getToken($token->accessToken->expose())?->scope);
    }

    /** [contract:token-reader/exposes-expiry-date-token-carries] */
    public function testReaderExpiry(): void
    {
        $token = $this->readableToken();
        self::assertNotNull($token->accessTokenExpiresAt);
        self::assertEquals($token->accessTokenExpiresAt, $this->reader()->getToken($token->accessToken->expose())?->accessTokenExpiresAt);
    }

    /** [contract:token-reader/resolves-undefined-tokens-cannot-validate] */
    public function testUnknownAccessToken(): void
    {
        self::assertNull($this->reader()->getToken('unknown'));
    }
}
