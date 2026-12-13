<?php

declare(strict_types=1);

use Udibo\OAuth2\{ClientRegistration, RefreshToken, Secret, Token, TokenTypeHint, User};
use Udibo\OAuth2\Store\{RefreshTokenStoreInterface, TokenReaderInterface};
use Udibo\OAuth2\Testing\Contract\TokenReaderContract;
use Udibo\OAuth2\Testing\ManualClock;

trait TokenFixtures
{
    use TokenReaderContract;

    protected function tokenClient(int $number = 1): ClientRegistration
    {
        $client = new ClientRegistration("ct-$number");
        if ($this->clients()->get($client->id) === null) {
            $this->clients()->add($client);
        }
        return $client;
    }

    protected function tokenUser(int $number = 1): User
    {
        $user = new User("ut-$number", "name-$number");
        if ($this->users()->get($user->id()) === null) {
            $this->users()->add($user, new Secret('test'));
        }
        return $user;
    }

    protected function tokenClock(): ManualClock
    {
        return $this->clock;
    }

    protected function reader(): TokenReaderInterface
    {
        return $this->tokens();
    }

    protected function readableToken(): Token
    {
        return $this->tokens()->save($this->accessFixture());
    }

    public function testTokenTypeHints(): void
    {
        self::assertSame(TokenTypeHint::AccessToken, TokenTypeHint::parse('access_token'));
        self::assertSame('custom', TokenTypeHint::parse('custom')->value);
        $this->expectException(InvalidArgumentException::class);
        new Udibo\OAuth2\ExtensionTokenTypeHint('refresh_token');
    }

    public function testTokenConfiguration(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->tokens()->save(new Token(new Secret(''), $this->tokenClient()));
    }

    public function testStoredActorDepth(): void
    {
        $actor = null;
        for ($i = 0; $i < 9; ++$i) {
            $actor = new Udibo\OAuth2\ActorClaim('user', 'client', $actor);
        }
        $token = $this->accessFixture(actor: $actor);
        $this->expectException(InvalidArgumentException::class);
        $this->tokens()->save($token);
    }

    public function testStoredFamilyUpgrade(): void
    {
        $parent = $this->tokens()->saveRefreshToken($this->pairFixture(family: null, code: 'code'));
        self::assertNotNull($this->tokens()->rotate($parent, $this->pairFixture('b')));
        $spent = $this->tokens()->getRevokedRefreshToken('r-a');
        self::assertNotNull($spent);
        self::assertSame('family', $spent->familyId);
        self::assertFalse($this->tokens()->isWithinReplayGrace($spent, INF));
        $this->clock->set($this->clock->now()->modify('+500 milliseconds'));
        self::assertTrue($this->tokens()->isWithinReplayGrace($spent, 0.5));
        self::assertFalse($this->tokens()->isWithinReplayGrace($spent, 0.499));
        self::assertTrue($this->tokens()->revokeCode('code'));
        $this->assertGone('b');
    }

    protected function codeNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }

    protected function codes(): Udibo\OAuth2\Store\AuthorizationCodeServiceInterface
    {
        return $this->tokens()->authorizationCodes();
    }

    protected function exchanges(): Udibo\OAuth2\Store\AuthorizationCodeTokenStoreInterface
    {
        return $this->tokens();
    }

    protected function codeClient(): ClientRegistration
    {
        return $this->tokenClient();
    }

    protected function codeUser(): User
    {
        return $this->tokenUser();
    }

    public function testCodeIndexAfterRetirement(): void
    {
        foreach (['one', 'two'] as $name) {
            $grant = $this->codes()->save($this->makeCode());
            self::assertInstanceOf(Udibo\OAuth2\Store\Exchanged::class, $this->tokens()->exchangeCode('grant', $grant, $this->forExchange($name)));
            self::assertTrue($this->tokens()->revokeCode('grant'));
            self::assertNull($this->tokens()->getToken($name));
        }
    }

    public function testOverflowingCodeLifetime(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->tokens()->authorizationCodes(PHP_INT_MAX);
    }

    public function testZeroCodeLifetime(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->tokens()->authorizationCodes(0);
    }

    public function testCodeCredentialBoundary(): void
    {
        self::assertFalse($this->codes()->revoke(Secret::PLACEHOLDER));
        self::assertSame(Udibo\OAuth2\Store\Claimed::AlreadyUsed, $this->tokens()->exchangeCode('', $this->makeCode(), $this->forExchange()));
        $this->expectException(InvalidArgumentException::class);
        $this->codes()->save($this->makeCode(''));
    }

    protected function deviceNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }

    protected function devices(): Udibo\OAuth2\Store\DeviceAuthorizationServiceInterface
    {
        return $this->tokens()->devices();
    }

    protected function deviceClient(): ClientRegistration
    {
        return $this->tokenClient();
    }

    protected function deviceUser(int $number = 1): User
    {
        return $this->tokenUser($number);
    }

    protected function deviceTokens(): Udibo\OAuth2\Store\DeviceCodeTokenStoreInterface
    {
        return $this->tokens();
    }
}
