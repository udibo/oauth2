<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{Absent, AuthRequestRecord, Secret};
use Udibo\OAuth2\Store\{MemoryAuthRequestStorage, PdoAuthRequestStorage, StoredAuthRequestRecord};
use Udibo\OAuth2\Testing\ManualClock;

final class RequestAdapterTest extends TestCase
{
    private PDO $db;
    private ManualClock $clock;
    private Secret $key;

    protected function setUp(): void
    {
        $this->db = new PDO('sqlite::memory:');
        $this->db->exec(file_get_contents(__DIR__ . '/../schema/auth-requests.sql'));
        $this->clock = new ManualClock(new DateTimeImmutable('@123'));
        $this->key = new Secret(random_bytes(32));
    }

    private function store(string $owner = 'first'): PdoAuthRequestStorage
    {
        return new PdoAuthRequestStorage($this->db, $this->clock, $owner, $this->key, 1000, 2);
    }

    private function record(): AuthRequestRecord
    {
        return new AuthRequestRecord(new Secret('private-verifier'), $this->clock->now(), scope: '0');
    }

    private function rejects(Closure $run, string $exception = UnexpectedValueException::class): void
    {
        try {
            $run();
        } catch (Throwable $error) {
            self::assertInstanceOf($exception, $error);
            return;
        }
        self::fail('Expected rejection');
    }

    public function testPruningAndReinsertion(): void
    {
        foreach ([$this->store(), new MemoryAuthRequestStorage($this->clock, 1000, 2)] as $store) {
            $store->set('0', $this->record());
            $store->set('a', $this->record());
            $store->set('0', $this->record());
            $store->set('b', $this->record());
            self::assertNull($store->get('a'));
            self::assertSame(Absent::Value, $store->get('0')?->maxAge);
            self::assertSame('0', $store->get('0')?->scope);
            $this->clock->advance(2);
            $store->set('c', $this->record());
            self::assertNull($store->get('0'));
            self::assertNull($store->get('b'));
            self::assertNull($store->take(Secret::PLACEHOLDER));
            $this->rejects(fn() => $store->set('', $this->record()), InvalidArgumentException::class);
        }
    }

    public function testStorageIsolation(): void
    {
        $other = $this->store('other');
        $other->set('a', $this->record());
        foreach (['a','b','c'] as $slot) {
            $this->store()->set($slot, $this->record());
        }
        $this->store()->clear();
        self::assertNotNull($other->get('a'));
        $payload = $this->db->query('SELECT payload FROM udibo_requests')->fetchColumn();
        self::assertStringNotContainsString('private-verifier', base64_decode($payload));
        $this->db->exec("UPDATE udibo_requests SET slot = '" . hash('sha256', 'b') . "'");
        $this->rejects(fn() => $other->take('b'));
        $this->db->exec("UPDATE udibo_requests SET payload = 'broken'");
        $this->rejects(fn() => $other->take('b'));
        self::assertFalse($this->db->inTransaction());
    }

    public function testInvalidStoredFields(): void
    {
        $stored = StoredAuthRequestRecord::fromRecord($this->record());
        self::assertStringNotContainsString('private-verifier', print_r($stored, true));
        foreach (['createdAt' => 'bad', 'maxAge' => false, 'scope' => [], 'codeVerifier' => 0] as $name => $value) {
            $data = json_decode($stored->document()->expose());
            $data->$name = $value;
            $this->rejects(fn() => (new StoredAuthRequestRecord(new Secret(json_encode($data))))->restore());
        }
        $this->rejects(fn() => new AuthRequestRecord(new Secret('v'), $this->clock->now(), maxAge: -1), InvalidArgumentException::class);
        $this->rejects(fn() => new MemoryAuthRequestStorage($this->clock, maxEntries: 0), InvalidArgumentException::class);
        $this->rejects(fn() => $this->store(''), InvalidArgumentException::class);
    }

    public function testSuppressedDatabaseWrites(): void
    {
        $store = $this->store();
        $this->db->exec('CREATE TRIGGER skip BEFORE INSERT ON udibo_requests BEGIN SELECT RAISE(IGNORE); END');
        $this->rejects(fn() => $store->set('a', $this->record()), RuntimeException::class);
        $this->db->exec('DROP TRIGGER skip');
        $store->set('a', $this->record());
        $this->db->exec('CREATE TRIGGER skip BEFORE DELETE ON udibo_requests BEGIN SELECT RAISE(IGNORE); END');
        $this->rejects(fn() => $store->take('a'), RuntimeException::class);
        self::assertNotNull($store->get('a'));
    }
}
