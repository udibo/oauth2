<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ActorClaim, AuthenticationContext, AuthorizationCode, ClientInterface, Scope, Secret, UserInterface};
use Udibo\OAuth2\Store\AuthorizationCodeServiceInterface;

/**
 * Code generation, exact grant bindings and single use.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait AuthorizationCodeServiceContract
{
    /** @return AuthorizationCodeServiceInterface<TClient,TUser> Handle to this test's codes. */
    abstract protected function codes(): AuthorizationCodeServiceInterface;

    /** @return TClient Registered client. */
    abstract protected function codeClient(): ClientInterface;

    /** @return TUser Registered resource owner. */
    abstract protected function codeUser(): UserInterface;

    /** Time observed by the code service. */
    abstract protected function codeNow(): \DateTimeImmutable;

    /** @return list<bool> Release all revocations at the same barrier. */
    abstract protected function raceCodeClaims(#[\SensitiveParameter] string $code, int $workers): array;

    /** @return AuthorizationCode<TClient,TUser> */
    private function makeCode(string $name = 'grant'): AuthorizationCode
    {
        return new AuthorizationCode(
            new Secret($name),
            $this->codeNow()->modify('+10 minutes'),
            $this->codeClient(),
            $this->codeUser(),
            new Scope('openid 0'),
            'https://client.example/cb',
            'abc',
            'S256',
            'nonce',
            new AuthenticationContext($this->codeNow(), 'urn:level', ['pwd']),
            'https://api.example/%2f?a=0',
            new ActorClaim('actor', 'app', new ActorClaim('earlier', 'first')),
        );
    }

    /** [contract:authorization-code-service/generatecode-returns-unique-strings] */
    public function testCodeGeneration(): void
    {
        $client = $this->codeClient();
        $user = $this->codeUser();
        $a = $this->codes()->generateCode($client, $user);
        $b = $this->codes()->generateCode($client, $user);
        self::assertNotSame('', $a->expose());
        self::assertNotSame('', $b->expose());
        self::assertFalse($a->matches($b->expose()));
    }

    /** [contract:authorization-code-service/expiresat-returns-future-date] */
    public function testFutureCodeExpiry(): void
    {
        self::assertGreaterThan($this->codeNow(), $this->codes()->expiresAt($this->codeClient(), $this->codeUser()));
    }

    /** [contract:authorization-code-service/save-get-round-trips-authorization] */
    public function testSavedCode(): void
    {
        $code = $this->makeCode();
        $saved = $this->codes()->save($code);
        foreach ([$saved, $this->codes()->get('grant')] as $record) {
            self::assertNotNull($record);
            self::assertTrue($record->code->matches('grant'));
            self::assertSame($code->client->registration()->id, $record->client->registration()->id);
            self::assertSame($code->user->id(), $record->user->id());
            self::assertEquals($code->expiresAt, $record->expiresAt);
            self::assertEquals($code->scope, $record->scope);
            self::assertSame($code->redirectUri, $record->redirectUri);
            self::assertSame($code->nonce, $record->nonce);
            self::assertSame($code->challenge, $record->challenge);
            self::assertSame($code->challengeMethod, $record->challengeMethod);
            self::assertEquals($code->authenticationContext, $record->authenticationContext);
        }
    }

    /** [contract:authorization-code-service/preserves-exact-resource-through-save] */
    public function testCodeResource(): void
    {
        $code = $this->makeCode();
        self::assertSame($code->resource, $this->codes()->save($code)->resource);
        self::assertSame($code->resource, $this->codes()->get('grant')?->resource);
    }

    /** [contract:authorization-code-service/preserves-actor-through-save] */
    public function testCodeActor(): void
    {
        $code = $this->makeCode();
        self::assertEquals($code->actor, $this->codes()->save($code)->actor);
        self::assertEquals($code->actor, $this->codes()->get('grant')?->actor);
    }

    /** [contract:authorization-code-service/get-returns-undefined-unknown-code] */
    public function testUnknownAuthorizationCode(): void
    {
        self::assertNull($this->codes()->get('missing'));
    }

    /** [contract:authorization-code-service/get-finds-nothing-by-placeholder-code] */
    public function testRedactedAuthorizationCode(): void
    {
        $saved = $this->codes()->save($this->makeCode());
        self::assertNull($this->codes()->get((string) $saved->code));
        self::assertNotNull($this->codes()->get('grant'));
    }

    /** [contract:authorization-code-service/revoke-deletes-code-string] */
    public function testRevokeAuthorizationCode(): void
    {
        $this->codes()->save($this->makeCode());
        self::assertTrue($this->codes()->revoke('grant'));
        self::assertNull($this->codes()->get('grant'));
    }

    /** [contract:authorization-code-service/revoke-returns-false-unknown-code] */
    public function testRevokeMissingCode(): void
    {
        self::assertFalse($this->codes()->revoke('missing'));
    }

    /** [contract:authorization-code-service/revoke-answers-false-code-already] */
    public function testRevokeCodeTwice(): void
    {
        $this->codes()->save($this->makeCode());
        self::assertTrue($this->codes()->revoke('grant'));
        self::assertFalse($this->codes()->revoke('grant'));
    }

    /** [contract:authorization-code-service/revoke-claims-saved-code-exactly] */
    public function testConcurrentCodeClaims(): void
    {
        $this->codes()->save($this->makeCode());
        $results = $this->raceCodeClaims('grant', 8);
        self::assertCount(8, $results);
        self::assertCount(1, array_filter($results));
        self::assertNull($this->codes()->get('grant'));
    }
}
