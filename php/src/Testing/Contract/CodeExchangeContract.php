<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, Secret, Token, UserInterface};
use Udibo\OAuth2\Store\{AuthorizationCodeTokenStoreInterface, Claimed, Exchanged};

/**
 * Code claims and issued tokens must commit together.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait CodeExchangeContract
{
    /** @use AuthorizationCodeServiceContract<TClient,TUser> */
    use AuthorizationCodeServiceContract;

    /** @return AuthorizationCodeTokenStoreInterface<TClient,TUser> Store connected to codes(). */
    abstract protected function exchanges(): AuthorizationCodeTokenStoreInterface;

    /** @return list<bool> Release workers together, each issuing access-$index. */
    abstract protected function raceExchanges(#[\SensitiveParameter] string $code, int $workers): array;

    /** @return Token<TClient,TUser> */
    private function forExchange(string $name = 'access', string $code = 'grant'): Token
    {
        $record = $this->makeCode($code);
        return new Token(
            new Secret($name),
            $record->client,
            $record->user,
            scope: $record->scope,
            resource: $record->resource,
            code: $record->code,
            codeVerifierHash: hash('sha256', 'proof'),
            actor: $record->actor,
        );
    }

    /** @return Token<TClient,TUser> */
    private function issueCodeToken(): Token
    {
        $code = $this->codes()->save($this->makeCode());
        $result = $this->exchanges()->exchangeCode('grant', $code, $this->forExchange());
        self::assertInstanceOf(Exchanged::class, $result);
        self::assertTrue($result->token->accessToken->matches('access'));
        return $result->token;
    }

    /** [contract:code-exchange/claims-code-saves-token-call] */
    public function testExchangeCommit(): void
    {
        $this->issueCodeToken();
        self::assertNull($this->codes()->get('grant'));
        self::assertFalse($this->codes()->revoke('grant'));
        self::assertNotNull($this->exchanges()->getToken('access'));
        self::assertTrue($this->exchanges()->revokeCode('grant', $this->codeClient()));
        self::assertNull($this->exchanges()->getToken('access'));
    }

    /** [contract:code-exchange/keeps-codes-resource-token-saves] */
    public function testExchangeResource(): void
    {
        $expected = $this->makeCode()->resource;
        self::assertSame($expected, $this->issueCodeToken()->resource);
        self::assertSame($expected, $this->exchanges()->getToken('access')?->resource);
    }

    /** [contract:code-exchange/revokes-token-saved-codeverifierhash-was] */
    public function testExchangeProof(): void
    {
        $this->issueCodeToken();
        self::assertTrue($this->exchanges()->revokeCode('grant', $this->codeClient(), hash('sha256', 'proof')));
        self::assertNull($this->exchanges()->getToken('access'));
    }

    /** [contract:code-exchange/keeps-tokens-codeverifierhash-so-revokecode] */
    public function testExchangeWrongProof(): void
    {
        $this->issueCodeToken();
        self::assertFalse($this->exchanges()->revokeCode('grant', $this->codeClient(), hash('sha256', 'wrong')));
        self::assertNotNull($this->exchanges()->getToken('access'));
        self::assertTrue($this->exchanges()->revokeCode('grant', $this->codeClient(), hash('sha256', 'proof')));
        self::assertNull($this->exchanges()->getToken('access'));
    }

    /** [contract:code-exchange/refuses-code-was-already-claimed] */
    public function testUnavailableCode(): void
    {
        $code = $this->makeCode();
        self::assertSame(Claimed::AlreadyUsed, $this->exchanges()->exchangeCode('grant', $code, $this->forExchange('missing')));
        $this->issueCodeToken();
        self::assertSame(Claimed::AlreadyUsed, $this->exchanges()->exchangeCode('grant', $code, $this->forExchange('late')));
        self::assertNull($this->exchanges()->getToken('missing'));
        self::assertNull($this->exchanges()->getToken('late'));
        self::assertNotNull($this->exchanges()->getToken('access'));
    }

    /** [contract:code-exchange/keys-claim-saved-token-presented] */
    public function testPresentedCode(): void
    {
        $this->codes()->save($this->makeCode());
        $other = $this->codes()->save($this->makeCode('other'));
        $result = $this->exchanges()->exchangeCode('grant', $other, $this->forExchange(code: 'other'));
        self::assertInstanceOf(Exchanged::class, $result);
        self::assertNull($this->codes()->get('grant'));
        self::assertNotNull($this->codes()->get('other'));
        self::assertTrue($this->exchanges()->revokeCode('grant', $this->codeClient()));
        self::assertNull($this->exchanges()->getToken('access'));
    }

    /** [contract:code-exchange/gives-concurrent-exchanges-code-exactly] */
    public function testConcurrentExchanges(): void
    {
        $this->codes()->save($this->makeCode());
        $results = $this->raceExchanges('grant', 8);
        self::assertCount(8, $results);
        self::assertCount(1, array_filter($results));
        foreach ($results as $index => $issued) {
            self::assertSame($issued, $this->exchanges()->getToken("access-$index") !== null);
        }
        self::assertNull($this->codes()->get('grant'));
    }

    /** [contract:code-exchange/leaves-code-claimable-persists-nothing] */
    public function testFailedExchange(): void
    {
        $code = $this->codes()->save($this->makeCode());
        try {
            $this->exchanges()->exchangeCode('grant', $code, $this->forExchange(''));
        } catch (\InvalidArgumentException) {
            self::assertNotNull($this->codes()->get('grant'));
            self::assertNull($this->exchanges()->getToken(''));
            self::assertInstanceOf(Exchanged::class, $this->exchanges()->exchangeCode('grant', $code, $this->forExchange()));
            return;
        }
        self::fail('Expected invalid credential rejection');
    }
}
