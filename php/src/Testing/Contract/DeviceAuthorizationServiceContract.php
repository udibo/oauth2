<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, DeviceAuthorization, DeviceAuthorizationKey, Scope, Secret, UserInterface};
use Udibo\OAuth2\Store\DeviceAuthorizationServiceInterface;

/**
 * Device authorization decisions and single-use lookups in both code spaces.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait DeviceAuthorizationServiceContract
{
    /** @return DeviceAuthorizationServiceInterface<TClient,TUser> Device service under test. */
    abstract protected function devices(): DeviceAuthorizationServiceInterface;

    /** @return TClient Registered device client. */
    abstract protected function deviceClient(): ClientInterface;

    /** @return TUser Registered user for the given sequence number. */
    abstract protected function deviceUser(int $number = 1): UserInterface;

    /** Instant observed by the fixture clock. */
    abstract protected function deviceNow(): \DateTimeImmutable;

    /**
     * Run workers together using device and user keys in alternation.
     * For mixed races worker zero claims and worker one approves.
     * Approval worker i uses deviceUser(i + 1).
     * @param 'claim'|'approve'|'mixed' $action
     * @return list<bool>
     */
    abstract protected function raceDecisions(string $action, int $workers): array;

    /** @return DeviceAuthorization<TClient,TUser> */
    private function beginDevice(string $suffix = '', bool $expired = false): DeviceAuthorization
    {
        return $this->devices()->save(new DeviceAuthorization(
            new Secret('device' . $suffix),
            new Secret('user' . $suffix),
            $this->deviceNow()->modify($expired ? '-1 second' : '+10 minutes'),
            $this->deviceClient(),
            5,
            new Scope('read write'),
        ));
    }

    private function deviceGone(): void
    {
        self::assertNull($this->devices()->getByDeviceCode('device'));
        self::assertNull($this->devices()->getByUserCode('user'));
    }

    /** @param \Closure():mixed $attempt */
    private function rejectDecision(\Closure $attempt): void
    {
        try {
            $attempt();
        } catch (\DomainException) {
            self::addToAssertionCount(1);
            return;
        }
        self::fail('Expected device decision refusal');
    }

    /** [contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings] */
    public function testDeviceCredentials(): void
    {
        $client = $this->deviceClient();
        $a = $this->devices()->generateDeviceCode($client);
        $b = $this->devices()->generateUserCode($client);
        self::assertNotSame('', $a->expose());
        self::assertNotSame('', $b->expose());
        self::assertFalse($a->matches($this->devices()->generateDeviceCode($client)->expose()));
        self::assertFalse($b->matches($this->devices()->generateUserCode($client)->expose()));
        self::assertGreaterThan($this->deviceNow(), $this->devices()->expiresAt($client));
    }

    /** [contract:device-authorization-service/save-lookup-device-code] */
    public function testByDeviceCode(): void
    {
        $issued = $this->beginDevice();
        $record = $this->devices()->getByDeviceCode('device');
        self::assertNotNull($record);
        self::assertTrue($record->deviceCode->matches('device'));
        self::assertSame('', $record->userCode->expose());
        self::assertEquals($issued->expiresAt, $record->expiresAt);
        self::assertEquals($issued->scope, $record->scope);
        self::assertSame($issued->client->registration()->id, $record->client->registration()->id);
        self::assertSame(5, $record->intervalSeconds);
        self::assertFalse($record->key()->byUserCode);
    }

    /** [contract:device-authorization-service/save-lookup-user-code] */
    public function testByUserCode(): void
    {
        $issued = $this->beginDevice();
        $record = $this->devices()->getByUserCode('user');
        self::assertNotNull($record);
        self::assertTrue($record->userCode->matches('user'));
        self::assertSame('', $record->deviceCode->expose());
        self::assertSame($issued->client->registration()->id, $record->client->registration()->id);
        self::assertTrue($record->key()->byUserCode);
    }

    /** [contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown] */
    public function testUnknownDevice(): void
    {
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/getbydevicecode-getbyusercode-find-nothing-by-placeholder] */
    public function testDevicePlaceholder(): void
    {
        $this->beginDevice();
        self::assertNull($this->devices()->getByDeviceCode(Secret::PLACEHOLDER));
        self::assertNull($this->devices()->getByUserCode(Secret::PLACEHOLDER));
    }

    /** [contract:device-authorization-service/approve-marks-authorization-approving-user] */
    public function testApprovingOwner(): void
    {
        $this->beginDevice();
        $updated = $this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser());
        self::assertTrue($updated->authorized);
        self::assertSame($this->deviceUser()->id(), $this->devices()->getByDeviceCode('device')?->user?->id());
    }

    /** [contract:device-authorization-service/deny-marks-authorization-denied] */
    public function testDenyDevice(): void
    {
        $this->beginDevice();
        self::assertTrue($this->devices()->deny(DeviceAuthorizationKey::device('device'))->denied);
        self::assertTrue($this->devices()->getByUserCode('user')?->denied);
    }

    /** [contract:device-authorization-service/updatelastpolled-records-poll-time] */
    public function testDevicePoll(): void
    {
        $this->beginDevice();
        $updated = $this->devices()->updateLastPolled(DeviceAuthorizationKey::device('device'), 5);
        self::assertEquals($this->deviceNow(), $updated->lastPolled);
        self::assertEquals($updated->lastPolled, $this->devices()->getByDeviceCode('device')?->lastPolled);
    }

    /** [contract:device-authorization-service/revoke-answers-true-only-call] */
    public function testClaimOnce(): void
    {
        self::assertFalse($this->devices()->revoke(DeviceAuthorizationKey::device('device')));
        $this->beginDevice();
        self::assertTrue($this->devices()->revoke(DeviceAuthorizationKey::device('device')));
        self::assertFalse($this->devices()->revoke(DeviceAuthorizationKey::device('device')));
    }

    /** [contract:device-authorization-service/revoke-device-code-clears-both] */
    public function testClaimByDevice(): void
    {
        $this->beginDevice();
        self::assertTrue($this->devices()->revoke(DeviceAuthorizationKey::device('device')));
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/revoke-user-code-clears-both] */
    public function testClaimByUser(): void
    {
        $this->beginDevice();
        self::assertTrue($this->devices()->revoke(DeviceAuthorizationKey::user('user')));
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/revoke-answers-true-once-across] */
    public function testClaimAcrossKeys(): void
    {
        $this->beginDevice();
        self::assertTrue($this->devices()->revoke(DeviceAuthorizationKey::user('user')));
        self::assertFalse($this->devices()->revoke(DeviceAuthorizationKey::device('device')));
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/revoke-answers-true-exactly-n] */
    public function testConcurrentDeviceClaims(): void
    {
        $this->beginDevice();
        $results = $this->raceDecisions('claim', 8);
        self::assertCount(8, $results);
        self::assertCount(1, array_filter($results));
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/revoke-user-code-consumes-device-code] */
    public function testClaimApprovedDevice(): void
    {
        $this->beginDevice();
        $this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser());
        self::assertTrue($this->devices()->revoke(DeviceAuthorizationKey::user('user')));
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/approve-by-user-code] */
    public function testApproveByUser(): void
    {
        $this->beginDevice();
        self::assertTrue($this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser())->authorized);
        self::assertTrue($this->devices()->getByDeviceCode('device')?->authorized);
        self::assertSame($this->deviceUser()->id(), $this->devices()->getByUserCode('user')?->user?->id());
    }

    /** [contract:device-authorization-service/approve-by-device-code] */
    public function testApproveByDevice(): void
    {
        $this->beginDevice();
        self::assertTrue($this->devices()->approve(DeviceAuthorizationKey::device('device'), $this->deviceUser(), new Scope('read'))->authorized);
        self::assertSame('read', (string) $this->devices()->getByUserCode('user')?->scope);
        self::assertSame($this->deviceUser()->id(), $this->devices()->getByDeviceCode('device')?->user?->id());
    }

    /** [contract:device-authorization-service/deny-by-user-code] */
    public function testDenyByUser(): void
    {
        $this->beginDevice();
        self::assertTrue($this->devices()->deny(DeviceAuthorizationKey::user('user'))->denied);
        self::assertTrue($this->devices()->getByDeviceCode('device')?->denied);
    }

    /** [contract:device-authorization-service/approve-refuses-authorization-was-already] */
    public function testApproveClaimed(): void
    {
        $this->beginDevice();
        $this->devices()->revoke(DeviceAuthorizationKey::device('device'));
        $this->rejectDecision(fn() => $this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser()));
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/deny-refuses-authorization-was-already] */
    public function testDenyClaimed(): void
    {
        $this->beginDevice();
        $this->devices()->revoke(DeviceAuthorizationKey::user('user'));
        $this->rejectDecision(fn() => $this->devices()->deny(DeviceAuthorizationKey::device('device')));
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/approve-refuses-authorization-user-already] */
    public function testApproveTwice(): void
    {
        $this->beginDevice();
        $this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser());
        $this->rejectDecision(fn() => $this->devices()->approve(DeviceAuthorizationKey::device('device'), $this->deviceUser(2)));
        self::assertSame($this->deviceUser()->id(), $this->devices()->getByDeviceCode('device')?->user?->id());
    }

    /** [contract:device-authorization-service/approve-refuses-denied-authorization-which] */
    public function testApproveDenied(): void
    {
        $this->beginDevice();
        $this->devices()->deny(DeviceAuthorizationKey::device('device'));
        $this->rejectDecision(fn() => $this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser()));
        $stored = $this->devices()->getByDeviceCode('device');
        self::assertNotNull($stored);
        self::assertTrue($stored->denied);
        self::assertFalse($stored->authorized);
    }

    /** [contract:device-authorization-service/deny-refuses-approved-authorization-which] */
    public function testDenyApproved(): void
    {
        $this->beginDevice();
        $this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser());
        $this->rejectDecision(fn() => $this->devices()->deny(DeviceAuthorizationKey::device('device')));
        $stored = $this->devices()->getByUserCode('user');
        self::assertNotNull($stored);
        self::assertTrue($stored->authorized);
        self::assertFalse($stored->denied);
    }

    /** [contract:device-authorization-service/approve-refuses-expired-authorization] */
    public function testApproveExpired(): void
    {
        $this->beginDevice(expired: true);
        $this->rejectDecision(fn() => $this->devices()->approve(DeviceAuthorizationKey::user('user'), $this->deviceUser()));
        self::assertFalse($this->devices()->getByDeviceCode('device')?->authorized);
    }

    /** [contract:device-authorization-service/deny-refuses-expired-authorization] */
    public function testDenyExpired(): void
    {
        $this->beginDevice(expired: true);
        $this->rejectDecision(fn() => $this->devices()->deny(DeviceAuthorizationKey::user('user')));
        self::assertFalse($this->devices()->getByUserCode('user')?->denied);
    }

    /** [contract:device-authorization-service/approve-takes-effect-exactly-n] */
    public function testConcurrentApprovals(): void
    {
        $this->beginDevice();
        for ($i = 1; $i <= 8; ++$i) {
            $this->deviceUser($i);
        }
        $results = $this->raceDecisions('approve', 8);
        self::assertCount(8, $results);
        $winners = array_keys($results, true, true);
        self::assertCount(1, $winners);
        self::assertSame($this->deviceUser($winners[0] + 1)->id(), $this->devices()->getByDeviceCode('device')?->user?->id());
    }

    /** [contract:device-authorization-service/approve-racing-claim-never-restores] */
    public function testApprovalDuringClaim(): void
    {
        $this->beginDevice();
        $this->deviceUser(2);
        $results = $this->raceDecisions('mixed', 2);
        self::assertCount(2, $results);
        self::assertTrue($results[0]);
        $this->deviceGone();
    }

    /** [contract:device-authorization-service/updatelastpolled-by-device-code] */
    public function testDeviceSlowDown(): void
    {
        $this->beginDevice();
        $updated = $this->devices()->updateLastPolled(DeviceAuthorizationKey::device('device'), 10);
        self::assertSame(10, $updated->intervalSeconds);
        self::assertSame(10, $this->devices()->getByDeviceCode('device')?->intervalSeconds);
        self::assertEquals($this->deviceNow(), $this->devices()->getByUserCode('user')?->lastPolled);
    }
}
