<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;

/**
 * Contracts for a shared store that prunes only expired requests on clear.
 * @phpstan-require-extends TestCase
 */
trait ScopedAuthRequestStorageContract
{
    use PendingRequestCases;

    /** Configured request lifetime in seconds. */
    abstract protected function scopedClearLifetimeSeconds(): int;

    /** [contract:auth-request-storage/set-get-delete/leaves-every-progress-record-place] */
    public function testScopedClearPreservesPending(): void
    {
        $first = $this->pending();
        $second = $this->pending('two');
        $this->requests()->set('a', $first);
        $this->requests()->set('b', $second);
        $this->requests()->clear();
        $this->sameRequest($first, $this->requests()->get('a'));
        $this->sameRequest($second, $this->requests()->take('b'));
    }

    /** [contract:auth-request-storage/set-get-delete/removes-record-past-any-lifetime] */
    public function testScopedClearPrunesStale(): void
    {
        $lifetime = $this->scopedClearLifetimeSeconds();
        self::assertGreaterThan(0, $lifetime);
        $age = new \DateInterval('PT' . ($lifetime + 1) . 'S');
        $this->requests()->set('old', new \Udibo\OAuth2\AuthRequestRecord(new \Udibo\OAuth2\Secret('old'), $this->requestNow()->sub($age)));
        $this->requests()->clear();
        self::assertNull($this->requests()->get('old'));
        self::assertNull($this->requests()->take('old'));
    }
}
