<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;

/**
 * Combine with AuthRequestStorageContract or ScopedAuthRequestStorageContract.
 * Use a fresh connection for every requests() call and each concurrent worker.
 * @phpstan-require-extends TestCase
 */
trait DurableAuthRequestStorageContract
{
    use PendingRequestCases;

    /** [contract:auth-request-storage/independent-handles/keeps-record-after-writer-closes] */
    public function testRequestAfterClose(): void
    {
        $writer = $this->requests();
        $writer->set('a', $record = $this->pending());
        unset($writer);
        $this->sameRequest($record, $this->requests()->take('a'));
        self::assertNull($this->requests()->get('a'));
    }

    /** [contract:auth-request-storage/independent-handles/hands-record-exactly-n-handles] */
    public function testIndependentRequestClaims(): void
    {
        $this->testConcurrentRequestClaims();
    }
}
