<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{ListableSessionServiceInterface, RevocableSessionServiceInterface, SessionSummary};

/**
 * Test session listings together with revocation using the same fixture.
 * @phpstan-require-extends TestCase
 */
trait ListableSessionServiceContract
{
    use RevocableSessionServiceContract;

    /** Return a service that lists and revokes the same sessions. */
    abstract protected function identitySessions(): ListableSessionServiceInterface&RevocableSessionServiceInterface;

    /** [contract:listable-session-service/returns-empty-list-user-without] */
    public function testIdentitySessionEmptyList(): void
    {
        self::assertSame([], $this->identitySessions()->listByUser('alice'));
    }

    /** [contract:listable-session-service/lists-only-owners-live-sessions] */
    public function testIdentitySessionList(): void
    {
        $start = new \DateTimeImmutable('@100');
        $end = new \DateTimeImmutable('@140');
        $now = new \DateTimeImmutable('@123');
        $ended = new SessionSummary('revoked', $start, $start);
        $this->addIdentitySession('alice', $ended, $end);
        $this->identitySessions()->revokeAllByUser('alice');
        $this->addIdentitySession('alice', new SessionSummary('expired', $start, $start), $now);
        $this->addIdentitySession('alice', new SessionSummary('idle', $start, $start), $end, $now);
        $oldest = new SessionSummary('one', $start, $start);
        $latest = new SessionSummary('two', $start, new \DateTimeImmutable('@122'), 'contract-browser', 'Example City, US');
        $middle = new SessionSummary('three', $start, new \DateTimeImmutable('@121'));
        foreach ([$oldest, $latest, $middle] as $summary) {
            $this->addIdentitySession('alice', $summary, $end);
        }
        $other = new SessionSummary('four', $start, $now);
        $this->addIdentitySession('bob', $other, $end);
        $rows = $this->identitySessions()->listByUser('alice');
        self::assertSame(['two', 'three', 'one'], array_column($rows, 'id'));
        foreach ([$latest, $middle, $oldest] as $index => $expected) {
            $row = $rows[$index];
            self::assertEquals($expected->createdAt, $row->createdAt);
            self::assertEquals($expected->lastSeenAt, $row->lastSeenAt);
            self::assertSame([], array_diff(array_keys(get_object_vars($row)), ['id', 'createdAt', 'lastSeenAt', 'userAgent', 'location']));
            if ($row->userAgent !== null) {
                self::assertSame($expected->userAgent, $row->userAgent);
            }
            if ($row->location !== null) {
                self::assertSame($expected->location, $row->location);
            }
        }
        self::assertEquals([$other], $this->identitySessions()->listByUser('bob'));
    }

    /** [contract:listable-session-service/removes-revoked-sessions-from-authoritative] */
    public function testIdentitySessionListRevocation(): void
    {
        $this->seedIdentitySessions();
        self::assertSame(2, $this->identitySessions()->revokeOthers('alice', 'one'));
        self::assertSame(['one'], array_column($this->identitySessions()->listByUser('alice'), 'id'));
        self::assertFalse($this->liveIdentitySession('alice', 'two'));
        self::assertSame(1, $this->identitySessions()->revokeAllByUser('alice'));
        self::assertSame([], $this->identitySessions()->listByUser('alice'));
        self::assertSame(['four'], array_column($this->identitySessions()->listByUser('bob'), 'id'));
    }
}
