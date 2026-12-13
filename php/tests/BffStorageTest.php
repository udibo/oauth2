<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Bff\{PdoSessionStore,MemorySessionStore,SessionData,StoredSessionData};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Client\TokenBundle;
use Udibo\OAuth2\Secret;

final class BffStorageTest extends TestCase
{
    public function testMalformedStoredRecord(): void
    {
        $base = ['access' => 'a','type' => 'Bearer','created' => '2026-01-01T00:00:00.000000+00:00','updated' => '2026-01-01T00:00:00.000000+00:00'];
        foreach ([[],['user' => []] + $base,['created' => 'today'] + $base,['scope' => 0] + $base] as $input) {
            try {
                (new StoredSessionData(new Secret(json_encode($input, JSON_THROW_ON_ERROR))))->restore();
                self::fail();
            } catch (UnexpectedValueException) {
                $this->addToAssertionCount(1);
            }
        }
    }
    public function testPdoBindingAndWaitDeadline(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/bff-sessions.sql'));
        $key = new Secret(str_repeat('x', 32));
        $first = new PdoSessionStore($db, $clock, 'app', $key);
        $now = 0;
        $waiter = new PdoSessionStore($db, $clock, 'app', $key, waitSeconds: 1, monotonicNanoseconds: static function () use (&$now) {
            return $now;
        }, waitMicroseconds: static function (int $us) use (&$now) {
            $now += 1000000000;
        });
        $data = new SessionData(new TokenBundle(new Secret('private-access-token'), 'Bearer'), $clock->now(), $clock->now());
        $id = $first->create($data)->expose();
        self::assertNull((new PdoSessionStore($db, $clock, 'other', $key))->read($id));
        $first->withRefreshLock($id, function () use ($waiter, $id) {
            try {
                $waiter->withRefreshLock($id, static fn() => true);
                self::fail();
            } catch (RuntimeException $error) {
                self::assertStringContainsString('unavailable', $error->getMessage());
            }
        });
        self::assertSame(1000000000, $now);
        $row = $db->query('SELECT payload FROM udibo_bff_sessions')->fetchColumn();
        self::assertStringNotContainsString('private-access-token', $row);
        $db->exec("UPDATE udibo_bff_sessions SET payload='invalid'");
        $this->expectException(UnexpectedValueException::class);
        $first->read($id);
    }
    public function testLeaseCannotEscapeByCloning(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $store = new MemorySessionStore($clock);
        $id = $store->create(new SessionData(new TokenBundle(new Secret('access'), 'Bearer'), $clock->now(), $clock->now()));
        $this->expectException(LogicException::class);
        $store->withRefreshLock($id->expose(), static fn($lease) => clone $lease);
    }
    public function testInvalidSettingsAndRecursion(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        foreach ([fn() => new MemorySessionStore($clock, 0),fn() => new PdoSessionStore(new PDO('sqlite::memory:'), $clock, 'app', new Secret('short'))] as $invalid) {
            try {
                $invalid();
                self::fail();
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $store = new MemorySessionStore($clock);
        $data = new SessionData(new TokenBundle(new Secret('access'), 'Bearer'), $clock->now(), $clock->now());
        $id = $store->create($data)->expose();
        $this->expectException(LogicException::class);
        $store->withRefreshLock($id, fn() => $store->withRefreshLock($id, static fn() => true));
    }
}
