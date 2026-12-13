<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Store\{Passkey, PasskeyAddResult, PasskeyStoreInterface, PasskeyUse};

/**
 * Public credential registration and counter persistence.
 * @phpstan-require-extends TestCase
 */
trait PasskeyStoreContract
{
    /** Provide an isolated store visible to all workers for this case. */
    abstract protected function passkeys(): PasskeyStoreInterface;

    /**
     * Release eight workers together. Register distinct IDs for user-1 at limit 3,
     * register cred-a for user-1 at limit 25, or use cred-a from zero to worker index + 1.
     * @param 'limit'|'duplicate'|'use' $action
     * @return list<bool|string> Usage results or registration enum values.
     */
    abstract protected function racePasskeys(string $action): array;

    private function credentialFixture(string $id = 'cred-a', string $user = 'user-1', string $rp = 'login.example.com', string $bytes = "\1\2\3\4"): Passkey
    {
        return new Passkey($id, $user, $rp, $bytes, 0, ['internal', 'hybrid'], '00000000-0000-0000-0000-000000000000', true, true, 'Laptop', new \DateTimeImmutable($id === 'cred-b' ? '2026-01-02T00:00:00Z' : '2026-01-01T00:00:00Z'));
    }

    private function registeredPasskey(): PasskeyStoreInterface
    {
        $store = $this->passkeys();
        self::assertSame(PasskeyAddResult::Added, $store->addPasskey($this->credentialFixture(), 25));
        return $store;
    }

    /** [contract:passkey-store/stores-returns-passkey-fields-intact] */
    public function testPasskeyFields(): void
    {
        self::assertEquals($this->credentialFixture(), $this->registeredPasskey()->findPasskey('cred-a'));
    }

    /** [contract:passkey-store/stores-post-quantum-sized-public] */
    public function testPasskeyLargeKey(): void
    {
        $bytes = '';
        for ($i = 0; $i < 2600; ++$i) {
            $bytes .= chr($i % 251);
        }
        $key = $this->credentialFixture('cred-pq', bytes: $bytes);
        self::assertSame(PasskeyAddResult::Added, $this->passkeys()->addPasskey($key, 25));
        self::assertEquals($key, $this->passkeys()->findPasskey('cred-pq'));
    }

    /** [contract:passkey-store/lists-users-passkeys-oldest-first] */
    public function testPasskeyList(): void
    {
        $store = $this->registeredPasskey();
        $second = $this->credentialFixture('cred-b', rp: 'other.example.com');
        $store->addPasskey($second, 25);
        $store->addPasskey($this->credentialFixture('cred-c', 'user-2'), 25);
        self::assertEquals([$this->credentialFixture(), $second], $store->listPasskeys('user-1'));
        self::assertEquals([$this->credentialFixture()], $store->listPasskeys('user-1', 'login.example.com'));
    }

    /** [contract:passkey-store/refuses-credential-id-already-registered] */
    public function testPasskeyDuplicate(): void
    {
        $store = $this->registeredPasskey();
        self::assertSame(PasskeyAddResult::Duplicate, $store->addPasskey($this->credentialFixture(user: 'user-2'), 25));
        self::assertSame('user-1', $store->findPasskey('cred-a')?->userId);
    }

    /** [contract:passkey-store/treats-credential-id-unique-across] */
    public function testPasskeyGlobalId(): void
    {
        $store = $this->registeredPasskey();
        self::assertSame(PasskeyAddResult::Duplicate, $store->addPasskey($this->credentialFixture(user: 'user-2', rp: 'other.example.com'), 25));
        self::assertSame('login.example.com', $store->findPasskey('cred-a')?->rpId);
    }

    /** [contract:passkey-store/refuses-record-use-removed-passkey] */
    public function testPasskeyRemoved(): void
    {
        $store = $this->registeredPasskey();
        self::assertTrue($store->removePasskey('user-1', 'cred-a'));
        self::assertFalse($store->recordUse('cred-a', new PasskeyUse(0, 1, true, new \DateTimeImmutable('@123'))));
    }

    /** [contract:passkey-store/refuses-passkey-over-per-user] */
    public function testPasskeyLimit(): void
    {
        $store = $this->registeredPasskey();
        self::assertSame(PasskeyAddResult::Added, $store->addPasskey($this->credentialFixture('cred-b'), 2));
        self::assertSame(PasskeyAddResult::LimitReached, $store->addPasskey($this->credentialFixture('cred-c'), 2));
        self::assertSame(PasskeyAddResult::Added, $store->addPasskey($this->credentialFixture('cred-d', 'user-2'), 2));
    }

    /** [contract:passkey-store/holds-per-user-limit-under] */
    public function testPasskeyLimitRace(): void
    {
        $results = array_count_values($this->passkeyRegistrations('limit'));
        self::assertSame(3, $results['added']);
        self::assertSame(5, $results['limit_reached']);
        self::assertCount(3, $this->passkeys()->listPasskeys('user-1'));
    }

    /**
     * @param 'limit'|'duplicate' $action
     * @return list<string>
     */
    private function passkeyRegistrations(string $action): array
    {
        $values = [];
        foreach ($this->racePasskeys($action) as $result) {
            self::assertIsString($result);
            $values[] = $result;
        }
        return $values;
    }

    /** [contract:passkey-store/adds-passkey-same-credential-races] */
    public function testPasskeyIdRace(): void
    {
        $results = array_count_values($this->passkeyRegistrations('duplicate'));
        self::assertSame(1, $results['added']);
        self::assertSame(7, $results['duplicate']);
    }

    /** [contract:passkey-store/records-use-only-sign-count] */
    public function testPasskeyCounter(): void
    {
        $store = $this->registeredPasskey();
        $instant = new \DateTimeImmutable('2026-02-01T00:00:00Z');
        self::assertTrue($store->recordUse('cred-a', new PasskeyUse(0, 5, false, $instant)));
        $record = $store->findPasskey('cred-a');
        self::assertNotNull($record);
        self::assertSame(5, $record->signCount);
        self::assertFalse($record->backedUp);
        self::assertEquals($instant, $record->lastUsedAt);
        self::assertFalse($store->recordUse('cred-a', new PasskeyUse(0, 6, true, $instant)));
        self::assertEquals($record, $store->findPasskey('cred-a'));
    }

    /** [contract:passkey-store/lets-several-concurrent-uses-same] */
    public function testPasskeyUseRace(): void
    {
        $store = $this->registeredPasskey();
        $wins = array_keys($this->racePasskeys('use'), true, true);
        self::assertCount(1, $wins);
        self::assertSame($wins[0] + 1, $store->findPasskey('cred-a')?->signCount);
    }

    /** [contract:passkey-store/renames-removes-only-owners-passkey] */
    public function testPasskeyOwner(): void
    {
        $store = $this->registeredPasskey();
        self::assertFalse($store->renamePasskey('user-2', 'cred-a', 'Phone'));
        self::assertFalse($store->removePasskey('user-2', 'cred-a'));
        self::assertEquals($this->credentialFixture(), $store->findPasskey('cred-a'));
        self::assertTrue($store->renamePasskey('user-1', 'cred-a', 'Phone'));
        self::assertSame('Phone', $store->findPasskey('cred-a')?->name);
        self::assertTrue($store->removePasskey('user-1', 'cred-a'));
        self::assertNull($store->findPasskey('cred-a'));
    }
}
