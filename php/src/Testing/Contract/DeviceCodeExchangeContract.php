<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, DeviceAuthorization, DeviceAuthorizationKey, Secret, Token, UserInterface};
use Udibo\OAuth2\Store\{Claimed, DeviceCodeTokenStoreInterface, Exchanged};

/**
 * Atomic device exchange. Each worker issues device-access-$index.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait DeviceCodeExchangeContract
{
    /** @use DeviceAuthorizationServiceContract<TClient,TUser> */
    use DeviceAuthorizationServiceContract;

    /** @return DeviceCodeTokenStoreInterface<TClient,TUser> Store paired with devices(). */
    abstract protected function deviceTokens(): DeviceCodeTokenStoreInterface;

    /** @return list<bool> Start the exchanges at one barrier. */
    abstract protected function raceDeviceExchanges(int $workers): array;

    /** @return DeviceAuthorization<TClient,TUser> */
    private function approvedDevice(string $suffix = ''): DeviceAuthorization
    {
        $issued = $this->beginDevice($suffix);
        return $this->devices()->approve($issued->key(), $this->deviceUser());
    }

    /** @return Token<TClient,TUser> */
    private function deviceToken(string $name = 'device-access'): Token
    {
        return new Token(new Secret($name), $this->deviceClient(), $this->deviceUser());
    }

    /** [contract:device-code-exchange/claims-authorization-both-codes-saves] */
    public function testRedeemDevice(): void
    {
        $record = $this->approvedDevice();
        $result = $this->deviceTokens()->exchangeDeviceCode('device', $record, $this->deviceToken());
        self::assertInstanceOf(Exchanged::class, $result);
        self::assertTrue($result->token->accessToken->matches('device-access'));
        $this->deviceGone();
        self::assertFalse($this->devices()->revoke(DeviceAuthorizationKey::user('user')));
        self::assertNotNull($this->deviceTokens()->getToken('device-access'));
    }

    /** [contract:device-code-exchange/refuses-authorization-was-already-claimed] */
    public function testAlreadyClaimedDevice(): void
    {
        $record = $this->approvedDevice();
        self::assertTrue($this->devices()->revoke(DeviceAuthorizationKey::user('user')));
        self::assertSame(Claimed::AlreadyUsed, $this->deviceTokens()->exchangeDeviceCode('device', $record, $this->deviceToken()));
        self::assertNull($this->deviceTokens()->getToken('device-access'));
        $this->deviceGone();
    }

    /** [contract:device-code-exchange/keys-claim-presented-device-code] */
    public function testPresentedDeviceCredential(): void
    {
        $this->approvedDevice();
        $other = $this->approvedDevice('-other');
        self::assertInstanceOf(Exchanged::class, $this->deviceTokens()->exchangeDeviceCode('device', $other, $this->deviceToken()));
        $this->deviceGone();
        self::assertNotNull($this->devices()->getByUserCode('user-other'));
        self::assertNotNull($this->devices()->getByDeviceCode('device-other'));
        self::assertNotNull($this->deviceTokens()->getToken('device-access'));
    }

    /** [contract:device-code-exchange/persists-exactly-token-n-concurrent] */
    public function testConcurrentDeviceExchanges(): void
    {
        $this->approvedDevice();
        $results = $this->raceDeviceExchanges(8);
        self::assertCount(8, $results);
        self::assertCount(1, array_filter($results));
        foreach ($results as $i => $won) {
            self::assertSame($won, $this->deviceTokens()->getToken("device-access-$i") !== null);
        }
        $this->deviceGone();
    }

    /** [contract:device-code-exchange/leaves-authorization-claimable-persists-nothing] */
    public function testInvalidDeviceToken(): void
    {
        $record = $this->approvedDevice();
        try {
            $this->deviceTokens()->exchangeDeviceCode('device', $record, $this->deviceToken(''));
        } catch (\InvalidArgumentException) {
            self::assertNotNull($this->devices()->getByDeviceCode('device'));
            self::assertNotNull($this->devices()->getByUserCode('user'));
            self::assertNull($this->deviceTokens()->getToken(''));
            self::assertInstanceOf(Exchanged::class, $this->deviceTokens()->exchangeDeviceCode('device', $record, $this->deviceToken()));
            $this->deviceGone();
            return;
        }
        self::fail('Expected an invalid access credential to be refused');
    }
}
