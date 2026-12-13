<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, UserInterface};
use Udibo\OAuth2\Store\Exchanged;

/**
 * Open each service on a new handle and each competitor in a separate worker.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait DurableCodeExchangeContract
{
    /** @use CodeExchangeContract<TClient,TUser> */
    use CodeExchangeContract;

    /** [contract:code-exchange/independent-handles/exchanges-code-after-writer-closes] */
    public function testCodeAfterClose(): void
    {
        $this->codes()->save($this->makeCode());
        $grant = $this->codes()->get('grant');
        self::assertNotNull($grant);
        self::assertInstanceOf(Exchanged::class, $this->exchanges()->exchangeCode('grant', $grant, $this->forExchange()));
        self::assertNull($this->codes()->get('grant'));
        self::assertNotNull($this->exchanges()->getToken('access'));
    }

    /** [contract:code-exchange/independent-handles/hands-code-exactly-n-handles] */
    public function testIndependentExchanges(): void
    {
        $this->testConcurrentExchanges();
    }

    /** [contract:code-exchange/rolls-claim-back-insert-fails] */
    public function testCodeClaimRollback(): void
    {
        $grant = $this->codes()->save($this->makeCode());
        $existing = $this->forExchange('collision', 'existing');
        $this->exchanges()->save($existing);
        try {
            $this->exchanges()->exchangeCode('grant', $grant, $this->forExchange('collision'));
        } catch (\RuntimeException) {
            self::assertNotNull($this->codes()->get('grant'));
            self::assertFalse($this->exchanges()->revokeCode('grant'));
            self::assertNotNull($this->exchanges()->getToken('collision'));
            self::assertInstanceOf(Exchanged::class, $this->exchanges()->exchangeCode('grant', $grant, $this->forExchange()));
            self::assertNull($this->codes()->get('grant'));
            self::assertNotNull($this->exchanges()->getToken('access'));
            return;
        }
        self::fail('Expected a uniqueness conflict');
    }
}
