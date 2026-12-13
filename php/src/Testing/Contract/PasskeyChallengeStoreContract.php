<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Store\{PasskeyChallenge, PasskeyCeremonyKind, PasskeyChallengeStoreInterface};

/**
 * Single-use ceremony storage tests for a fresh store per test.
 * @phpstan-require-extends TestCase
 */
trait PasskeyChallengeStoreContract
{
    /** Open a handle to this test's challenge store. */
    abstract protected function challenges(): PasskeyChallengeStoreInterface;

    /** Read the store's fixture clock. */
    abstract protected function challengeNow(): \DateTimeImmutable;

    /**
     * Release independent takers together and return their results.
     * @return list<PasskeyChallenge|null>
     */
    abstract protected function raceChallenges(#[\SensitiveParameter] string $id, int $workers): array;

    private function fixtureChallenge(): PasskeyChallenge
    {
        return new PasskeyChallenge('c2lnbi1tZQ', PasskeyCeremonyKind::Authentication, 'login.example.com', $this->challengeNow()->modify('+60 seconds'), 'user-1');
    }

    /** [contract:passkey-challenge-store/returns-stored-challenge-once] */
    public function testChallengeOnce(): void
    {
        $id = 'ceremony-1';
        $value = $this->fixtureChallenge();
        $this->challenges()->put($id, $value);
        self::assertEquals($value, $this->challenges()->take($id));
        self::assertNull($this->challenges()->take($id));
    }

    /** [contract:passkey-challenge-store/returns-undefined-unknown-ceremony] */
    public function testMissingChallenge(): void
    {
        self::assertNull($this->challenges()->take('missing'));
    }

    /** [contract:passkey-challenge-store/hands-challenge-exactly-several-concurrent] */
    public function testConcurrentChallenge(): void
    {
        $id = 'ceremony-1';
        $value = $this->fixtureChallenge();
        $this->challenges()->put($id, $value);
        $results = $this->raceChallenges($id, 8);
        self::assertCount(8, $results);
        self::assertEquals([$value], array_values(array_filter($results, static fn(?PasskeyChallenge $c): bool => $c !== null)));
        self::assertNull($this->challenges()->take($id));
    }
}
