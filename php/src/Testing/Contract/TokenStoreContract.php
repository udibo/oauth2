<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ActorClaim, AuthenticationContext, ClientInterface, RefreshToken, Scope, Secret, Token, TokenConfirmation, TokenTypeHint, UserInterface};
use Udibo\OAuth2\Store\{CodeRevocationInterface, RefreshTokenStoreInterface};
use Udibo\OAuth2\Testing\ManualClock;

/**
 * Token lifecycle, proof binding, delegation and guarded code revocation.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait TokenStoreContract
{
    /** @return RefreshTokenStoreInterface<TClient,TUser>&CodeRevocationInterface<TClient> New handle to this test's store. */
    abstract protected function tokens(): RefreshTokenStoreInterface&CodeRevocationInterface;

    /** @return TClient Registered client, stable for this sequence number. */
    abstract protected function tokenClient(int $number = 1): ClientInterface;

    /** @return TUser Registered user, stable for this sequence number. */
    abstract protected function tokenUser(int $number = 1): UserInterface;

    /** Shared fixture clock. */
    abstract protected function tokenClock(): ManualClock;

    /** @return list<bool> Results of simultaneous refresh revocations. */
    abstract protected function raceRevocations(#[\SensitiveParameter] string $value, int $workers): array;

    /** @return list<bool> Results of simultaneous rotations, each issuing a distinct successor. */
    abstract protected function raceRotations(#[\SensitiveParameter] string $value, int $workers): array;

    /** @return Token<TClient,TUser> */
    private function accessFixture(string $name = 'a', ?int $user = 1, ?string $code = null, ?string $verifier = null, ?TokenConfirmation $binding = null, ?ActorClaim $actor = null, ?string $parent = null): Token
    {
        $now = $this->tokenClock()->now();
        return new Token(
            new Secret($name),
            $this->tokenClient(),
            $user === null ? null : $this->tokenUser($user),
            $now->modify('+1 hour'),
            new Scope('read write'),
            'https://api.example.com/%2f?f=0',
            code: $code === null ? null : new Secret($code),
            codeVerifierHash: $verifier,
            authenticationContext: new AuthenticationContext($now, 'urn:test', ['pwd']),
            actor: $actor,
            exchangedFrom: $parent === null ? null : hash('sha256', $parent),
            confirmation: $binding,
        );
    }

    /** @return RefreshToken<TClient,TUser> */
    private function pairFixture(string $name = 'a', ?string $family = 'family', ?string $code = null, ?string $verifier = null, int $user = 1, bool $expired = false, ?TokenConfirmation $binding = null): RefreshToken
    {
        $now = $this->tokenClock()->now();
        return new RefreshToken(
            $this->accessFixture($name, $user, $code, $verifier, $binding),
            new Secret('r-' . $name),
            $now->modify($expired ? '-1 second' : '+1 day'),
            $family,
            $now,
        );
    }

    /** @return RefreshToken<TClient,TUser> */
    private function startFamily(?string $code = null, ?string $verifier = null): RefreshToken
    {
        return $this->tokens()->saveRefreshToken($this->pairFixture(code: $code, verifier: $verifier));
    }

    private function rotated(?string $code = null, ?string $verifier = null): void
    {
        $parent = $this->startFamily($code, $verifier);
        self::assertNotNull($this->tokens()->rotate($parent, $this->pairFixture('b')));
    }

    private function assertGone(string $name): void
    {
        self::assertNull($this->tokens()->getToken($name));
        self::assertNull($this->tokens()->getRefreshToken('r-' . $name));
    }

    private function assertLive(string $name): void
    {
        self::assertNotNull($this->tokens()->getToken($name));
        self::assertNotNull($this->tokens()->getRefreshToken('r-' . $name));
    }

    /** [contract:token-store/preserves-exact-resource-through-save] */
    public function testStoredResource(): void
    {
        $requested = $this->accessFixture();
        $token = $this->tokens()->save($requested);
        self::assertSame($requested->resource, $token->resource);
        self::assertSame($requested->resource, $this->tokens()->getToken('a')?->resource);
    }

    /** [contract:token-store/resource-bound-refresh/preserves-exact-resource-through-save] */
    public function testRefreshResource(): void
    {
        $requested = $this->pairFixture();
        $pair = $this->tokens()->saveRefreshToken($requested);
        self::assertSame($requested->token->resource, $pair->token->resource);
        self::assertSame($requested->token->resource, $this->tokens()->getToken('a')?->resource);
        self::assertSame($requested->token->resource, $this->tokens()->getRefreshToken('r-a')?->token->resource);
    }

    /** [contract:token-store/resource-bound-refresh/preserves-exact-resource-rotations-successor] */
    public function testRotatedResource(): void
    {
        $parent = $this->startFamily();
        $next = $this->pairFixture('b');
        $resource = $next->token->resource;
        self::assertSame($resource, $this->tokens()->rotate($parent, $next)?->token->resource);
        self::assertSame($resource, $this->tokens()->getToken('b')?->resource);
        self::assertSame($resource, $this->tokens()->getRevokedRefreshToken('r-a')?->token->resource);
        self::assertSame($resource, $this->tokens()->getRefreshToken('r-b')?->token->resource);
    }

    /** [contract:token-store/save-gettoken/round-trips-access-only-token] */
    public function testAccessRoundTrip(): void
    {
        $original = $this->tokens()->save($this->accessFixture());
        $read = $this->tokens()->getToken('a');
        self::assertNotNull($read);
        self::assertTrue($read->accessToken->matches('a'));
        self::assertSame($original->client->registration()->id, $read->client->registration()->id);
        self::assertSame($original->user?->id(), $read->user?->id());
        self::assertEquals($original->scope, $read->scope);
        self::assertEquals($original->accessTokenExpiresAt, $read->accessTokenExpiresAt);
        self::assertEquals($original->authenticationContext, $read->authenticationContext);
    }

    /** [contract:token-store/save-gettoken/returns-undefined-unknown-access-token] */
    public function testMissingAccess(): void
    {
        self::assertNull($this->tokens()->getToken('missing'));
    }

    /** [contract:token-store/save-gettoken/finds-nothing-by-placeholder-access-token] */
    public function testRedactedAccess(): void
    {
        $this->tokens()->save($this->accessFixture());
        self::assertNull($this->tokens()->getToken(Secret::PLACEHOLDER));
    }

    /** [contract:token-store/tokens-no-user/round-trips-token-no-user] */
    public function testClientOnlyAccess(): void
    {
        $this->tokens()->save($this->accessFixture(user: null));
        $read = $this->tokens()->getToken('a');
        self::assertNotNull($read);
        self::assertNull($read->user);
    }

    /** [contract:token-store/tokens-no-user/revokes-token-no-user] */
    public function testClientOnlyRevocation(): void
    {
        $this->tokens()->save($this->accessFixture(user: null));
        self::assertTrue($this->tokens()->revoke('a', TokenTypeHint::AccessToken));
        self::assertNull($this->tokens()->getToken('a'));
    }

    /** [contract:token-store/save-getrefreshtoken/round-trips-refresh-token] */
    public function testRefreshRoundTrip(): void
    {
        $original = $this->startFamily();
        $pair = $this->tokens()->getRefreshToken('r-a');
        self::assertNotNull($pair);
        self::assertTrue($pair->refreshToken->matches('r-a'));
        self::assertEquals($original->refreshTokenExpiresAt, $pair->refreshTokenExpiresAt);
        self::assertEquals($original->familyCreatedAt, $pair->familyCreatedAt);
        self::assertSame('family', $pair->familyId);
        self::assertEquals($original->token->scope, $pair->token->scope);
        self::assertEquals($original->token->authenticationContext, $pair->token->authenticationContext);
    }

    /** [contract:token-store/save-getrefreshtoken/returns-undefined-unknown-refresh-token] */
    public function testMissingRefresh(): void
    {
        self::assertNull($this->tokens()->getRefreshToken('missing'));
    }

    /** [contract:token-store/save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token] */
    public function testRedactedRefresh(): void
    {
        $this->startFamily();
        self::assertNull($this->tokens()->getRefreshToken(Secret::PLACEHOLDER));
    }

    /** [contract:token-store/revoke/revokes-access-token-string] */
    public function testRevokeAccess(): void
    {
        $this->startFamily();
        self::assertTrue($this->tokens()->revoke('a', TokenTypeHint::AccessToken));
        $this->assertGone('a');
    }

    /** [contract:token-store/revoke/revokes-refresh-token-string-hint] */
    public function testRevokeRefresh(): void
    {
        $this->startFamily();
        self::assertTrue($this->tokens()->revoke('r-a', TokenTypeHint::RefreshToken));
        $this->assertGone('a');
    }

    /** [contract:token-store/revoke/returns-false-unknown-token-string] */
    public function testRevokeUnknown(): void
    {
        self::assertFalse($this->tokens()->revoke('missing', TokenTypeHint::AccessToken));
    }

    /** [contract:token-store/revoke/answers-true-only-call-removed] */
    public function testRevokeOnce(): void
    {
        $this->startFamily();
        self::assertTrue($this->tokens()->revoke('r-a', TokenTypeHint::RefreshToken));
        self::assertFalse($this->tokens()->revoke('r-a', TokenTypeHint::RefreshToken));
    }

    /** [contract:token-store/revoke/claims-saved-refresh-token-exactly] */
    public function testConcurrentRevoke(): void
    {
        $this->startFamily();
        $results = $this->raceRevocations('r-a', 8);
        self::assertCount(8, $results);
        self::assertCount(1, array_filter($results));
        $this->assertGone('a');
    }

    /** [contract:token-store/revokebyuser/revokes-every-access-refresh-token] */
    public function testRevokeUser(): void
    {
        $this->startFamily();
        $this->tokens()->save($this->accessFixture('solo'));
        $this->tokens()->saveRefreshToken($this->pairFixture('b', 'other', user: 2));
        self::assertTrue($this->tokens()->revokeByUser($this->tokenUser()->id()));
        $this->assertGone('a');
        self::assertNull($this->tokens()->getToken('solo'));
        $this->assertLive('b');
    }

    /** [contract:token-store/revokebyuser/keeps-users-families-revoked-after] */
    public function testBlockUserFamilies(): void
    {
        $this->startFamily();
        $this->tokens()->revokeByUser($this->tokenUser()->id());
        $this->tokens()->saveRefreshToken($this->pairFixture('b'));
        $this->assertGone('b');
    }

    /** [contract:token-store/revokebyuser/answers-false-user-no-tokens] */
    public function testMissingUserTokens(): void
    {
        self::assertFalse($this->tokens()->revokeByUser('missing'));
    }

    /** [contract:token-store/revokecode/revokes-every-token-issued-under] */
    public function testRevokeByCode(): void
    {
        $this->startFamily('code');
        $this->tokens()->save($this->accessFixture('solo', code: 'code'));
        self::assertTrue($this->tokens()->revokeCode('code'));
        $this->assertGone('a');
        self::assertNull($this->tokens()->getToken('solo'));
    }

    /** [contract:token-store/revokecode/returns-false-no-tokens-were] */
    public function testMissingCode(): void
    {
        self::assertFalse($this->tokens()->revokeCode('missing'));
    }

    /** [contract:token-store/revokecode/revokes-nothing-client-other-than] */
    public function testWrongCodeClient(): void
    {
        $this->startFamily('code');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(2)));
        $this->assertLive('a');
    }

    /** [contract:token-store/revokecode/revokes-client-codes-tokens-were] */
    public function testCorrectCodeClient(): void
    {
        $this->startFamily('code');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(2)));
        self::assertTrue($this->tokens()->revokeCode('code', $this->tokenClient()));
        $this->assertGone('a');
    }

    /** [contract:token-store/revokecode/revokes-nothing-rotated-family-client] */
    public function testRotatedWrongClient(): void
    {
        $this->rotated('code');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(2)));
        $this->assertLive('b');
    }

    /** [contract:token-store/revokecode/revokes-nothing-codeverifierhash-other-than] */
    public function testWrongVerifier(): void
    {
        $this->startFamily('code', 'proof');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(), 'wrong'));
        $this->assertLive('a');
    }

    /** [contract:token-store/revokecode/revokes-codeverifierhash-codes-tokens-were] */
    public function testCorrectVerifier(): void
    {
        $this->startFamily('code', 'proof');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(), 'wrong'));
        self::assertTrue($this->tokens()->revokeCode('code', $this->tokenClient(), 'proof'));
        $this->assertGone('a');
    }

    /** [contract:token-store/revokecode/revokes-nothing-another-client-presents] */
    public function testOtherVerifierClient(): void
    {
        $this->startFamily('code', 'proof');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(2), 'proof'));
        $this->assertLive('a');
    }

    /** [contract:token-store/revokecode/revokes-nothing-codeverifierhash-codes-tokens] */
    public function testUnexpectedVerifier(): void
    {
        $this->startFamily('code');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(), 'proof'));
        $this->assertLive('a');
    }

    /** [contract:token-store/revokecode/revokes-code-saved-codeverifierhash-none] */
    public function testAuthenticatedReplay(): void
    {
        $this->startFamily('code', 'proof');
        self::assertTrue($this->tokens()->revokeCode('code', $this->tokenClient()));
        $this->assertGone('a');
    }

    /** [contract:token-store/revokecode/revokes-nothing-rotated-family-codeverifierhash] */
    public function testRotatedWrongVerifier(): void
    {
        $this->rotated('code', 'proof');
        self::assertFalse($this->tokens()->revokeCode('code', $this->tokenClient(), 'wrong'));
        $this->assertLive('b');
    }

    /** [contract:token-store/refresh-token-rotation/keeps-rotated-out-refresh-token] */
    public function testTombstoneFamily(): void
    {
        $this->rotated();
        self::assertSame('family', $this->tokens()->getRevokedRefreshToken('r-a')?->familyId);
    }

    /** [contract:token-store/refresh-token-rotation/does-not-report-live-refresh] */
    public function testLiveNotRevoked(): void
    {
        $this->startFamily();
        self::assertNull($this->tokens()->getRevokedRefreshToken('r-a'));
    }

    /** [contract:token-store/refresh-token-rotation/returns-undefined-refresh-token-was] */
    public function testMissingTombstone(): void
    {
        self::assertNull($this->tokens()->getRevokedRefreshToken('missing'));
    }

    /** [contract:token-store/refresh-token-rotation/revokes-every-live-member-replayed] */
    public function testRevokeWholeFamily(): void
    {
        $this->startFamily();
        $this->tokens()->saveRefreshToken($this->pairFixture('b'));
        self::assertTrue($this->tokens()->revokeFamily('family'));
        $this->assertGone('a');
        $this->assertGone('b');
    }

    /** [contract:token-store/refresh-token-rotation/leaves-other-families-untouched] */
    public function testSeparateFamilies(): void
    {
        $this->startFamily();
        $this->tokens()->saveRefreshToken($this->pairFixture('b', 'other'));
        $this->tokens()->revokeFamily('family');
        $this->assertLive('b');
    }

    /** [contract:token-store/refresh-token-rotation/returns-false-family-has-no] */
    public function testEmptyFamily(): void
    {
        self::assertFalse($this->tokens()->revokeFamily('missing'));
    }

    /** [contract:token-store/refresh-token-rotation/rotates-call-parent-spent-stamped] */
    public function testStampedRotation(): void
    {
        $this->rotated();
        $this->assertGone('a');
        $this->assertLive('b');
        self::assertEquals($this->tokenClock()->now(), $this->tokens()->getRevokedRefreshToken('r-a')?->rotatedAt);
    }

    /** [contract:token-store/refresh-token-rotation/refuses-rotate-refresh-token-no] */
    public function testLostRotation(): void
    {
        $parent = $this->startFamily();
        $this->tokens()->revoke('r-a', TokenTypeHint::RefreshToken);
        self::assertNull($this->tokens()->rotate($parent, $this->pairFixture('b')));
        $this->assertGone('b');
    }

    /** [contract:token-store/refresh-token-rotation/finds-rotated-out-tokens-family] */
    public function testReplayEndsSuccessor(): void
    {
        $this->rotated();
        $family = $this->tokens()->getRevokedRefreshToken('r-a')?->familyId;
        self::assertNotNull($family);
        self::assertTrue($this->tokens()->revokeFamily($family));
        $this->assertGone('b');
    }

    /** [contract:token-store/refresh-token-rotation/revokes-rotated-successors-replayed-codes] */
    public function testCodeReplayEndsSuccessor(): void
    {
        $this->rotated('code');
        $this->tokens()->saveRefreshToken($this->pairFixture('c', 'other'));
        self::assertTrue($this->tokens()->revokeCode('code'));
        $this->assertGone('b');
        $this->assertLive('c');
    }

    /** [contract:token-store/refresh-token-rotation/leaves-rotatedat-unset-token-revoked] */
    public function testExplicitRevocationHasNoStamp(): void
    {
        $this->startFamily();
        $this->tokens()->revoke('a', TokenTypeHint::AccessToken);
        $spent = $this->tokens()->getRevokedRefreshToken('r-a');
        self::assertNotNull($spent);
        self::assertNull($spent->rotatedAt);
        self::assertFalse($this->tokens()->isWithinReplayGrace($spent, 1));
    }

    /** [contract:token-store/refresh-token-rotation/reports-whether-family-still-has] */
    public function testLiveFamily(): void
    {
        $this->startFamily();
        self::assertTrue($this->tokens()->hasLiveRefreshToken('family'));
        $this->tokens()->revokeFamily('family');
        self::assertFalse($this->tokens()->hasLiveRefreshToken('family'));
    }

    /** [contract:token-store/refresh-token-rotation/does-not-count-expired-refresh] */
    public function testExpiredFamily(): void
    {
        $this->tokens()->saveRefreshToken($this->pairFixture(expired: true));
        self::assertFalse($this->tokens()->hasLiveRefreshToken('family'));
    }

    /** [contract:token-store/refresh-token-rotation/returns-tombstone-token-inside-replay] */
    public function testReplayInsideGrace(): void
    {
        $this->rotated();
        $spent = $this->tokens()->getRevokedRefreshToken('r-a');
        self::assertNotNull($spent);
        self::assertTrue($this->tokens()->isWithinReplayGrace($spent, 1));
        $this->tokens()->revokeFamily('family');
        $this->assertGone('b');
    }

    /** [contract:token-store/refresh-token-rotation/judges-rotated-out-token-inside] */
    public function testGraceBoundary(): void
    {
        $this->rotated();
        $spent = $this->tokens()->getRevokedRefreshToken('r-a');
        self::assertNotNull($spent);
        self::assertTrue($this->tokens()->isWithinReplayGrace($spent, 1));
        $this->tokenClock()->advance(2);
        self::assertFalse($this->tokens()->isWithinReplayGrace($spent, 1));
    }

    /** [contract:dpop-token-storage/keeps-bound-tokens-confirmation-through] */
    public function testBoundReads(): void
    {
        $binding = new TokenConfirmation('thumbprint');
        $pair = $this->tokens()->saveRefreshToken($this->pairFixture(binding: $binding));
        self::assertEquals($binding, $this->tokens()->getToken('a')?->confirmation);
        self::assertEquals($binding, $this->tokens()->getRefreshToken('r-a')?->token->confirmation);
        $this->tokens()->rotate($pair, $this->pairFixture('b', binding: $binding));
        self::assertEquals($binding, $this->tokens()->getRevokedRefreshToken('r-a')?->token->confirmation);
        self::assertEquals($binding, $this->tokens()->getToken('b')?->confirmation);
    }

    /** [contract:dpop-token-storage/reads-token-saved-without-confirmation] */
    public function testUnboundRead(): void
    {
        $this->startFamily();
        self::assertNull($this->tokens()->getToken('a')?->confirmation);
    }

    /** [contract:token-exchange/round-trips-nested-actor-chain] */
    public function testNestedActor(): void
    {
        $this->tokens()->save($this->accessFixture());
        $actor = new ActorClaim('a', 'b', new ActorClaim('c', 'd'));
        $this->tokens()->save($this->accessFixture('b', actor: $actor, parent: 'a'));
        $child = $this->tokens()->getToken('b');
        self::assertEquals($actor, $child?->actor);
        self::assertSame(hash('sha256', 'a'), $child?->exchangedFrom);
    }

    /** [contract:token-exchange/leaves-token-saved-without-actor] */
    public function testAbsentActor(): void
    {
        $this->tokens()->save($this->accessFixture());
        $token = $this->tokens()->getToken('a');
        self::assertNotNull($token);
        self::assertNull($token->actor);
        self::assertNull($token->exchangedFrom);
    }

    /** [contract:token-exchange/ends-exchanged-tokens-recursively-subject] */
    public function testRecursiveExchange(): void
    {
        $this->tokens()->save($this->accessFixture());
        $this->tokens()->save($this->accessFixture('b', parent: 'a'));
        $this->tokens()->save($this->accessFixture('c', parent: 'b'));
        self::assertNotNull($this->tokens()->getToken('c'));
        $this->tokens()->revoke('a', TokenTypeHint::AccessToken);
        self::assertNull($this->tokens()->getToken('b'));
        self::assertNull($this->tokens()->getToken('c'));
    }

    /** [contract:token-exchange/keeps-subject-exchanged-token-revoked] */
    public function testParentSurvives(): void
    {
        $this->tokens()->save($this->accessFixture());
        $this->tokens()->save($this->accessFixture('b', parent: 'a'));
        $this->tokens()->revoke('b', TokenTypeHint::AccessToken);
        self::assertNotNull($this->tokens()->getToken('a'));
    }

    /** [contract:token-rotation/refuses-rotate-member-family-revoked] */
    public function testBlockedFamily(): void
    {
        $parent = $this->startFamily();
        $this->tokens()->revokeFamily('family');
        self::assertNull($this->tokens()->rotate($parent, $this->pairFixture('b')));
        $this->assertGone('b');
    }

    /** [contract:token-rotation/revokes-successor-rotation-committed-before] */
    public function testEndCommittedRotation(): void
    {
        $this->rotated();
        $this->tokens()->revokeFamily('family');
        $this->assertGone('b');
    }

    /** [contract:token-rotation/gives-concurrent-rotations-refresh-token] */
    public function testConcurrentRotation(): void
    {
        $this->startFamily();
        $results = $this->raceRotations('r-a', 8);
        self::assertCount(8, $results);
        self::assertCount(1, array_filter($results));
        foreach ($results as $i => $won) {
            self::assertSame($won, $this->tokens()->getToken("next-$i") !== null);
            self::assertSame($won, $this->tokens()->getRefreshToken("r-next-$i") !== null);
            self::assertNull($this->tokens()->getRevokedRefreshToken("r-next-$i"));
        }
        $this->assertGone('a');
        self::assertTrue($this->tokens()->hasLiveRefreshToken('family'));
    }

    /** Run a rotation and the given competing operation, releasing both at the same barrier.
     * @param 'family'|'code'|'user'|'revoke' $operation
     */
    abstract protected function raceRevocationWithRotation(string $operation): void;

    /** @param 'family'|'code'|'user'|'revoke' $operation */
    private function compete(string $operation): void
    {
        $this->startFamily('code');
        $this->raceRevocationWithRotation($operation);
        $this->assertGone('a');
        self::assertFalse($this->tokens()->hasLiveRefreshToken('family'));
        $this->assertGone('successor');
    }

    /** [contract:token-rotation/leaves-no-live-member-family] */
    public function testFamilyRevocationRace(): void
    {
        $this->compete('family');
    }

    /** [contract:token-rotation/leaves-no-live-member-code] */
    public function testCodeRevocationRace(): void
    {
        $this->compete('code');
    }

    /** [contract:token-rotation/leaves-no-live-member-users] */
    public function testUserRevocationRace(): void
    {
        $this->compete('user');
    }

    /** [contract:token-rotation/leaves-no-live-member-revoke] */
    public function testRefreshRevocationRace(): void
    {
        $this->compete('revoke');
    }

    /** [contract:token-rotation/leaves-parent-live-persists-nothing] */
    public function testDuplicateSuccessorRollback(): void
    {
        $parent = $this->startFamily();
        $this->tokens()->save($this->accessFixture('collision', null));
        try {
            $this->tokens()->rotate($parent, $this->pairFixture('collision'));
        } catch (\RuntimeException) {
            $this->assertLive('a');
            $existing = $this->tokens()->getToken('collision');
            self::assertNotNull($existing);
            self::assertNull($existing->user);
            self::assertNull($this->tokens()->getRefreshToken('r-collision'));
            self::assertNull($this->tokens()->getRevokedRefreshToken('r-a'));
            return;
        }
        self::fail('Duplicate access token inserted');
    }
}
