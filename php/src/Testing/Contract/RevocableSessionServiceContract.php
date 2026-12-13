<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{RevocableSessionServiceInterface, SessionSummary};

/**
 * Run the revocation cases against an isolated session service at time @123.
 * @phpstan-require-extends TestCase
 */
trait RevocableSessionServiceContract
{
    /** Return a handle to the current test's authoritative session service. */
    abstract protected function identitySessions(): RevocableSessionServiceInterface;

    /** Add a session visible to every handle of the service. */
    abstract protected function addIdentitySession(string $userId, SessionSummary $session, \DateTimeImmutable $expires, ?\DateTimeImmutable $idle = null): void;

    /** Query authoritative session status. */
    abstract protected function liveIdentitySession(string $userId, string $id): bool;

    /** @return list<int> Counts for eight simultaneous revokeAllByUser calls on alice. */
    abstract protected function raceSessionRevocation(): array;

    private function seedIdentitySessions(): void
    {
        foreach (['one', 'two', 'three', 'four'] as $id) {
            $this->addIdentitySession(
                $id === 'four' ? 'bob' : 'alice',
                new SessionSummary($id, new \DateTimeImmutable('@100'), new \DateTimeImmutable('@120')),
                new \DateTimeImmutable('@150'),
            );
        }
    }

    private function assertSessionRevocation(?string $keep = null): void
    {
        foreach (['one', 'two', 'three'] as $id) {
            self::assertSame($keep === $id, $this->liveIdentitySession('alice', $id));
        }
        self::assertTrue($this->liveIdentitySession('bob', 'four'));
    }

    /** [contract:revocable-session-service/reports-zero-users-without-sessions] */
    public function testIdentitySessionNone(): void
    {
        self::assertSame(0, $this->identitySessions()->revokeAllByUser('alice'));
        self::assertSame(0, $this->identitySessions()->revokeOthers('alice', 'two'));
    }

    /** [contract:revocable-session-service/revokes-all-selected-users-sessions] */
    public function testIdentitySessionAll(): void
    {
        $this->seedIdentitySessions();
        self::assertSame(3, $this->identitySessions()->revokeAllByUser('alice'));
        $this->assertSessionRevocation();
        self::assertSame(0, $this->identitySessions()->revokeAllByUser('alice'));
    }

    /** [contract:revocable-session-service/keeps-only-selected-current-session] */
    public function testIdentitySessionKeep(): void
    {
        $this->seedIdentitySessions();
        self::assertSame(2, $this->identitySessions()->revokeOthers('alice', 'two'));
        $this->assertSessionRevocation('two');
        self::assertSame(0, $this->identitySessions()->revokeOthers('alice', 'two'));
    }

    /** [contract:revocable-session-service/foreign-keepsessionid-cannot-exempt-selected] */
    public function testIdentitySessionForeign(): void
    {
        $this->seedIdentitySessions();
        self::assertSame(3, $this->identitySessions()->revokeOthers('alice', 'four'));
        $this->assertSessionRevocation();
    }

    /** [contract:revocable-session-service/does-not-double-count-concurrent] */
    public function testIdentitySessionConcurrent(): void
    {
        $this->seedIdentitySessions();
        $counts = $this->raceSessionRevocation();
        self::assertCount(8, $counts);
        self::assertSame(3, array_sum($counts));
        $this->assertSessionRevocation();
    }
}
