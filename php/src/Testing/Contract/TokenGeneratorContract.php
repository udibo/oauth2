<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{AccessTokenRequest, ClientInterface, RefreshTokenRequest, TokenGeneratorInterface, UserInterface};

/**
 * Uniqueness and client-only issuance checks.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait TokenGeneratorContract
{
    /** @return TokenGeneratorInterface<TClient,TUser> Fresh generator under test. */
    abstract protected function generator(): TokenGeneratorInterface;

    /** @return TClient Registered fixture client. */
    abstract protected function generatorClient(): ClientInterface;

    /** @return TUser Fixture resource owner. */
    abstract protected function generatorUser(): UserInterface;

    /** [contract:token-generator/produces-unique-access-tokens] */
    public function testDistinctAccessTokens(): void
    {
        $generator = $this->generator();
        $request = new AccessTokenRequest($this->generatorClient(), $this->generatorUser());
        $first = $generator->generateAccessToken($request);
        $second = $generator->generateAccessToken($request);
        self::assertTrue($first->expose() !== '' && $second->expose() !== '' && !$first->matches($second->expose()));
    }

    /** [contract:token-generator/produces-unique-refresh-tokens] */
    public function testDistinctRefreshTokens(): void
    {
        $generator = $this->generator();
        $request = new RefreshTokenRequest($this->generatorClient(), $this->generatorUser());
        $first = $generator->generateRefreshToken($request);
        $second = $generator->generateRefreshToken($request);
        self::assertTrue($first->expose() !== '' && $second->expose() !== '' && !$first->matches($second->expose()));
    }

    /** [contract:token-generator/generates-access-token-client-no-user] */
    public function testClientOnlyToken(): void
    {
        $token = $this->generator()->generateAccessToken(new AccessTokenRequest($this->generatorClient()));
        self::assertTrue($token->expose() !== '');
    }
}
