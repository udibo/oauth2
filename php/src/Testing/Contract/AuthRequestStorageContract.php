<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;

/**
 * Contracts for a private store that clears all pending requests.
 * @phpstan-require-extends TestCase
 */
trait AuthRequestStorageContract
{
    use PendingRequestCases;
    /** [contract:auth-request-storage/set-get-delete/clears-every-record] */
    public function testClearRequests(): void
    {
        $this->requests()->set('a', $this->pending());
        $this->requests()->set('b', $this->pending('two'));
        $this->requests()->clear();
        self::assertNull($this->requests()->get('a'));
        self::assertNull($this->requests()->get('b'));
    }
}
