<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, UserInterface};
use Udibo\OAuth2\Store\Exchanged;

/**
 * Use new service handles for every operation and independent workers at the barrier.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait DurableDeviceCodeExchangeContract
{
    /** @use DeviceCodeExchangeContract<TClient,TUser> */
    use DeviceCodeExchangeContract;

    /** [contract:device-code-exchange/rolls-claim-back-insert-fails] */
    public function testDeviceInsertRollback(): void
    {
        $record = $this->approvedDevice();
        $this->deviceTokens()->save($this->deviceToken('collision'));
        try {
            $this->deviceTokens()->exchangeDeviceCode('device', $record, $this->deviceToken('collision'));
        } catch (\RuntimeException) {
            self::assertTrue($this->devices()->getByDeviceCode('device')?->authorized);
            self::assertTrue($this->devices()->getByUserCode('user')?->authorized);
            self::assertNotNull($this->deviceTokens()->getToken('collision'));
            self::assertInstanceOf(Exchanged::class, $this->deviceTokens()->exchangeDeviceCode('device', $record, $this->deviceToken()));
            $this->deviceGone();
            return;
        }
        self::fail('Expected an insert conflict');
    }

    /** [contract:device-code-exchange/independent-handles/exchanges-authorization-after-writer-closes] */
    public function testApprovedDeviceAfterClose(): void
    {
        $this->approvedDevice();
        $record = $this->devices()->getByDeviceCode('device');
        self::assertNotNull($record);
        self::assertTrue($record->authorized);
        self::assertInstanceOf(Exchanged::class, $this->deviceTokens()->exchangeDeviceCode('device', $record, $this->deviceToken()));
        $this->deviceGone();
        self::assertNotNull($this->deviceTokens()->getToken('device-access'));
    }

    /** [contract:device-code-exchange/independent-handles/hands-authorization-exactly-n-handles] */
    public function testIndependentDeviceExchanges(): void
    {
        $this->testConcurrentDeviceExchanges();
    }
}
