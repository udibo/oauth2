<?php

declare(strict_types=1);

use Udibo\OAuth2\Testing\Contract\PasskeyChallengeStoreContract;
use Udibo\OAuth2\Store\{PasskeyChallenge, PasskeyCeremonyKind, PdoPasskeyChallengeStore};
use Udibo\OAuth2\{ClientRegistration, Secret, User};
use Udibo\OAuth2\Store\{PdoClientService, PdoUserService};
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Store\PdoWindowStore;
use Udibo\OAuth2\Testing\Contract\{DpopReplayStoreContract, RateLimitStoreContract};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/DirectoryFixtures.php';
require_once __DIR__ . '/TokenFixtures.php';
require_once __DIR__ . '/LockoutWorkers.php';

require_once __DIR__ . '/IdentityFixture.php';

require_once __DIR__ . '/Support.php';

final class PdoStoreTest extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\DpopAuthorizationCodeContract;
    use Refusals;
    use Udibo\OAuth2\Testing\Contract\SessionStoreContract;
    use DirectoryFixtures;
    use TokenFixtures;
    use Udibo\OAuth2\Testing\Contract\DurableDeviceCodeExchangeContract;
    use Udibo\OAuth2\Testing\Contract\DurableCodeExchangeContract;
    use Udibo\OAuth2\Testing\Contract\DurableTokenStoreContract;

    use PasskeyChallengeStoreContract;
    use DpopReplayStoreContract;
    use RateLimitStoreContract;

    use Udibo\OAuth2\Testing\Contract\AuthRequestStorageContract;
    use Udibo\OAuth2\Testing\Contract\DurableAuthRequestStorageContract;

    use Udibo\OAuth2\Testing\Contract\LockoutStoreContract;

    use Udibo\OAuth2\Testing\Contract\OtpStoreContract;
    use Udibo\OAuth2\Testing\Contract\MfaStoreContract;
    use Udibo\OAuth2\Testing\Contract\PasskeyStoreContract;
    use Udibo\OAuth2\Testing\Contract\ListableSessionServiceContract;
    use Udibo\OAuth2\Testing\Contract\TokenFlowStoreContract;
    use IdentityFixture;
    protected function browserClock(): ManualClock
    {
        return $this->clock;
    }
    public function testMaintenanceRollsBackAndRetriesIncompleteBatches(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec('CREATE TABLE udibo_codes (code_hash CHAR(64) PRIMARY KEY, payload TEXT NOT NULL)');
        $db->exec('CREATE TABLE udibo_tokens (access_hash CHAR(64) PRIMARY KEY, payload TEXT NOT NULL)');
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($db, $this->clock);
        try {
            $maintenance->backfill(1);
            self::fail('Migration required');
        } catch (LogicException $error) {
            self::assertStringContainsString('migrate', $error->getMessage());
        }
        $maintenance->migrate();
        self::assertContains('parent_hash', Udibo\OAuth2\Store\Database::columns($db, 'udibo_tokens'));
        $insert = $db->prepare('INSERT INTO udibo_codes (code_hash, payload) VALUES (?, ?)');
        $valid = trim(file_get_contents(__DIR__ . '/fixtures/authorization-code-0.2.3.json'));
        $insert->execute(['a', $valid]);
        foreach (['{}', '{"expiry":42}'] as $bad) {
            $insert->execute(['b', $bad]);
            try {
                $maintenance->backfill(2);
                self::fail('Malformed deadline accepted');
            } catch (UnexpectedValueException) {
                self::assertFalse($db->inTransaction());
                self::assertSame(0, (int) $db->query('SELECT COUNT(expires_ms) FROM udibo_codes')->fetchColumn());
            }
            $db->exec("DELETE FROM udibo_codes WHERE code_hash = 'b'");
        }
        $insert->execute(['b', $valid]);
        self::assertSame(2, $maintenance->backfill(2));
        self::assertSame(2, (int) $db->query('SELECT COUNT(expires_ms) FROM udibo_codes')->fetchColumn());
    }

    public function testMaintenanceRejectsInvalidBatchSizes(): void
    {
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance(new PDO('sqlite::memory:'), $this->clock);
        foreach ([0, -1, 10001] as $limit) {
            try {
                $maintenance->pruneExpired($limit);
                self::fail('Invalid limit accepted');
            } catch (InvalidArgumentException $error) {
                self::assertStringContainsString('Batch size', $error->getMessage());
            }
        }
    }

    public function testMaintenanceUpgradesLegacySchema(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec('CREATE TABLE udibo_codes (code_hash CHAR(64) PRIMARY KEY, payload TEXT NOT NULL)');
        $db->prepare('INSERT INTO udibo_codes VALUES (?, ?)')->execute([
            hash('sha256', 'code'), trim(file_get_contents(__DIR__ . '/fixtures/authorization-code-0.2.3.json')),
        ]);
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($db, $this->clock);
        $maintenance->migrate();
        self::assertSame(1, $maintenance->backfill(1));
        self::assertSame(0, $maintenance->pruneExpired(1));
        $this->clock->set(new DateTimeImmutable('@2000000000'));
        self::assertSame(1, $maintenance->pruneExpired(1));
    }

    public function testMaintenanceRacesSingleUseGrants(): void
    {
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($this->connection(), $this->clock);
        $maintenance->migrate();
        $this->codes()->save($this->makeCode());
        // Two workers read the live grant before the barrier. The third
        // prunes at a later clock tick, just after the grant expires.
        foreach (['code', 'device'] as $kind) {
            if ($kind === 'device') {
                $this->approvedDevice();
            }
            $outcomes = $this->race(3, [$this->dsn, 'grant', 'maintenance', $kind, null]);
            self::assertCount(1, array_filter($outcomes));
            foreach ([1, 2] as $i) {
                $name = $kind === 'code' ? "access-$i" : "device-access-$i";
                self::assertSame($outcomes[$i], $this->tokens()->getToken($name) !== null);
            }
            self::assertNull($this->codes()->get('grant'));
        }
        $this->deviceGone();
    }

    public function testMaintenancePreservesExchangeParents(): void
    {
        $db = $this->connection();
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($db, $this->clock);
        $maintenance->migrate();
        $this->tokens()->save(new Udibo\OAuth2\Token(new Secret('parent'), $this->tokenClient(), null, new DateTimeImmutable('@124')));
        $this->tokens()->save(new Udibo\OAuth2\Token(new Secret('child'), $this->tokenClient(), exchangedFrom: hash('sha256', 'parent')));
        $db->exec("UPDATE udibo_tokens SET parent_hash = NULL WHERE parent_hash <> ''");
        $this->clock->set(new DateTimeImmutable('@800'));
        self::assertSame(0, $maintenance->pruneExpired(10));
        self::assertSame(1, $maintenance->backfill(10));
        self::assertSame(0, $maintenance->pruneExpired(10));
        self::assertNotNull($this->tokens()->getToken('child'));
    }

    public function testMaintenanceBackfillsAndPreservesRefreshHistory(): void
    {
        $db = $this->connection();
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($db, $this->clock);
        $maintenance->migrate();
        $maintenance->migrate();
        $this->codes()->save($this->makeCode());
        $this->beginDevice();
        $this->tokens()->save(new Udibo\OAuth2\Token(new Secret('short'), $this->tokenClient(), null, new DateTimeImmutable('@124')));
        $this->tokens()->save(new Udibo\OAuth2\Token(new Secret('permanent'), $this->tokenClient()));
        $this->tokens()->saveRefreshToken(new Udibo\OAuth2\RefreshToken(
            new Udibo\OAuth2\Token(new Secret('paired'), $this->tokenClient(), null, new DateTimeImmutable('@124')),
            new Secret('refresh'),
            new DateTimeImmutable('@125'),
        ));
        self::assertTrue($this->tokens()->revoke('refresh', Udibo\OAuth2\TokenTypeHint::RefreshToken));
        self::assertSame(0, $maintenance->pruneExpired(10));
        $db->exec('UPDATE udibo_codes SET expires_ms = NULL');
        $db->exec('UPDATE udibo_devices SET expires_ms = NULL');
        $db->exec('UPDATE udibo_tokens SET access_expires_ms = NULL, parent_hash = NULL');
        self::assertNotNull($this->codes()->get('grant'));
        self::assertNotNull($this->devices()->getByDeviceCode('device'));
        self::assertNotNull($this->tokens()->getToken('short'));
        self::assertSame(1, $maintenance->backfill(1));
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($db, $this->clock);
        for ($i = 0; $i < 4; ++$i) {
            $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($db, $this->clock);
            self::assertSame(1, $maintenance->backfill(1));
        }
        $maintenance = new Udibo\OAuth2\Store\PdoMaintenance($db, $this->clock);
        self::assertSame(0, $maintenance->backfill(10));
        $this->clock->set(new DateTimeImmutable('@800'));
        self::assertSame(2, $maintenance->pruneExpired(2));
        self::assertSame(1, $maintenance->pruneExpired(2));
        self::assertSame(0, $maintenance->pruneExpired(2));
        self::assertNotNull($this->tokens()->getRevokedRefreshToken('refresh'));
        self::assertNotNull($this->tokens()->getToken('permanent'));
    }

    public function testBrowserLookupBoundary(): void
    {
        $store = $this->browserSessions();
        foreach (['',Secret::PLACEHOLDER] as $value) {
            self::assertNull($store->read($value));
            $store->destroy($value);
            foreach ([fn() => $store->withRefreshLock($value, static fn() => true),fn() => $store->update($value, $this->browserData())] as $operation) {
                try {
                    $operation();
                    self::fail();
                } catch (Udibo\OAuth2\Bff\SessionUnavailable) {
                    $this->addToAssertionCount(1);
                }
            }
        }
        $this->clock->set(new DateTimeImmutable('@123.900'));
        $cookie = $store->create($this->browserData())->expose();
        $this->clock->set(new DateTimeImmutable('@183.100'));
        self::assertNotNull($store->read($cookie));
        self::assertSame(0, $store->destroyByLogout(new Udibo\OAuth2\Client\LogoutTokenSubject('local', null)));
        self::assertSame(1, $store->destroyByLogout(new Udibo\OAuth2\Client\LogoutTokenSubject('op', null)));
        self::assertNull($store->read($cookie));
        $this->expectException(Udibo\OAuth2\Bff\SessionUnavailable::class);
        $store->withRefreshLock($cookie, static fn() => true);
    }

    protected function browserSessions(): Udibo\OAuth2\Bff\PdoSessionStore
    {
        return new Udibo\OAuth2\Bff\PdoSessionStore($this->connection(), $this->clock, 'browser', new Secret(str_repeat('k', 32)), 60);
    }
    protected function competeForSession(#[SensitiveParameter] string $cookie, bool $throw): array
    {
        $marker = tempnam(sys_get_temp_dir(), 'first');
        try {
            $values = $this->race(2, [$this->dsn,$cookie,'browser',$throw,$marker]);
            sort($values);
            return $values;
        } finally {
            if (is_file($marker)) {
                unlink($marker);
            }
        }
    }
    public function testBrowserExpiredLease(): void
    {
        $store = new Udibo\OAuth2\Bff\PdoSessionStore($this->connection(), $this->clock, 'browser', new Secret(str_repeat('k', 32)), 60, 1);
        $id = $store->create($this->browserData())->expose();
        $oldData = $this->browserData();
        $store->withRefreshLock($id, function ($old) use ($id, $oldData) {
            $this->clock->advance(2);
            $this->browserSessions()->withRefreshLock($id, function () use ($old, $oldData) {
                self::assertFalse($old->destroy('refresh0'));
                $this->expectException(RuntimeException::class);
                $old->update($oldData);
            });
        });
    }

    protected function raceDecisions(string $action, int $workers): array
    {
        return $this->race($workers, [$this->dsn, 'device', 'device-action', $action, null]);
    }

    protected function raceDeviceExchanges(int $workers): array
    {
        return $this->raceDecisions('exchange', $workers);
    }

    protected function raceCodeClaims(#[SensitiveParameter] string $code, int $workers): array
    {
        return $this->race($workers, [$this->dsn, $code, 'claim-code', null, null]);
    }

    protected function raceExchanges(#[SensitiveParameter] string $code, int $workers): array
    {
        return $this->race($workers, [$this->dsn, $code, 'exchange-code', null, null]);
    }

    protected function rejectSuccessorInsert(): void
    {
        // The successor has the same owner as the spent parent. This constraint
        // fails the insert after the claim, without requiring trigger privileges.
        $this->connection()->exec('CREATE UNIQUE INDEX reject_next ON udibo_tokens (user_key)');
    }

    public function testExchangesAuthorizationCodeSavedByComposerRelease023(): void
    {
        $this->users()->add(new User('u1', 'alice'), new Secret('test'));
        $this->clients()->add(new ClientRegistration('client'));
        $this->clock->set(new DateTimeImmutable('@1800000000'));
        // The exact JSON bytes are part of the store contract. Only strip the file newline.
        $payload = file_get_contents(__DIR__ . '/fixtures/authorization-code-0.2.3.json');
        self::assertIsString($payload);
        $this->connection()->prepare('INSERT INTO udibo_codes (code_hash, payload) VALUES (?, ?)')->execute([
            hash('sha256', 'code'),
            rtrim($payload, "\r\n"),
        ]);
        $store = $this->tokens();
        $record = $store->authorizationCodes()->get('code');
        self::assertNotNull($record);
        self::assertNull($record->dpopJkt);
        $token = new Udibo\OAuth2\Token(new Secret('access'), $record->client, $record->user, code: $record->code, codeVerifierHash: hash('sha256', 'proof'));
        self::assertInstanceOf(Udibo\OAuth2\Store\Exchanged::class, $store->exchangeCode('code', $record, $token));
        self::assertNotNull($this->tokens()->getToken('access'));
    }

    protected function tokens(): Udibo\OAuth2\Store\PdoTokenStore
    {
        return new Udibo\OAuth2\Store\PdoTokenStore($this->connection(), $this->clients(), $this->users(), $this->clock);
    }

    protected function raceRevocations(#[SensitiveParameter] string $value, int $workers): array
    {
        return $this->race($workers, [$this->dsn, $value, 'revoke', null, null]);
    }

    protected function raceRotations(#[SensitiveParameter] string $value, int $workers): array
    {
        return $this->race($workers, [$this->dsn, $value, 'rotate', null, null]);
    }

    protected function raceRevocationWithRotation(string $operation): void
    {
        $this->race(2, [$this->dsn, 'r-a', 'compete', $operation, null]);
    }

    public function testRejectedTransactionTrace(): void
    {
        $db = $this->connection();
        $store = new Udibo\OAuth2\Store\PdoTokenStore($db, $this->clients(), $this->users(), $this->clock);
        $db->beginTransaction();
        $old = ini_set('zend.exception_ignore_args', '0');
        try {
            $store->revoke('private-test-value', Udibo\OAuth2\TokenTypeHint::AccessToken);
        } catch (LogicException $exception) {
            self::assertStringNotContainsString('private-test-value', print_r($exception->getTrace(), true));
            return;
        } finally {
            ini_set('zend.exception_ignore_args', $old);
            $db->rollBack();
        }
        self::fail('Expected transaction guard');
    }

    public function testRefreshScopeSurvivesRotationAndReopen(): void
    {
        $client = $this->tokenClient();
        $grant = new Udibo\OAuth2\Scope('read write');
        $parent = new Udibo\OAuth2\RefreshToken(
            new Udibo\OAuth2\Token(new Secret('initial'), $client, scope: $grant),
            new Secret('original'),
            familyId: 'family',
            familyCreatedAt: $this->clock->now(),
        );
        $this->tokens()->saveRefreshToken($parent);
        $prior = $this->tokens()->getRefreshToken('original');
        self::assertNotNull($prior);
        self::assertNull($prior->refreshScope);
        $next = new Udibo\OAuth2\RefreshToken(
            new Udibo\OAuth2\Token(new Secret('access'), $client, scope: new Udibo\OAuth2\Scope('read')),
            new Secret('renew'),
            familyId: $prior->familyId,
            familyCreatedAt: $prior->familyCreatedAt,
            refreshScope: $grant,
        );
        self::assertNotNull($this->tokens()->rotate($prior, $next));
        $reopened = $this->tokens()->getRefreshToken('renew');
        self::assertSame('read write', (string) $reopened?->refreshScope);
        self::assertSame('read', (string) $this->tokens()->getToken('access')?->scope);
        self::assertSame('family', $reopened?->familyId);
        self::assertNull($this->tokens()->getRefreshToken('original'));
    }

    public function testInconsistentTokenRows(): void
    {
        $db = $this->connection();
        $parent = $this->startFamily('code');
        $original = json_decode($db->query('SELECT payload FROM udibo_tokens')->fetchColumn(), flags: JSON_THROW_ON_ERROR);
        $write = $db->prepare('UPDATE udibo_tokens SET payload = ?');
        foreach (['accessHash' => hash('sha256', 'unrelated'), 'clientId' => null, 'userId' => 3, 'accessExpiry' => 'bad', 'familyId' => 'foreign', 'codeHash' => null, 'context' => (object) ['amr' => [false]]] as $key => $value) {
            $data = clone $original;
            $data->$key = $value;
            $write->execute([json_encode($data, JSON_THROW_ON_ERROR)]);
            $this->reject(fn() => $this->tokens()->rotate($parent, $this->pairFixture('b')), UnexpectedValueException::class);
        }
        unset($original->confirmation);
        $write->execute([json_encode($original, JSON_THROW_ON_ERROR)]);
        $this->reject(fn() => $this->tokens()->getToken('a'), UnexpectedValueException::class);
        $write->execute(['[]']);
        $this->reject(fn() => $this->tokens()->getToken('a'), UnexpectedValueException::class);
    }

    public function testSqliteTokenRollback(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/tokens.sql'));
        $store = new Udibo\OAuth2\Store\PdoTokenStore($db, $this->clients(), $this->users(), $this->clock);
        $parent = $store->saveRefreshToken($this->pairFixture());
        $db->exec('CREATE TRIGGER fail BEFORE INSERT ON udibo_tokens BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->rotate($parent, $this->pairFixture('b')), RuntimeException::class);
        self::assertNotNull($store->getRefreshToken('r-a'));
        self::assertNull($store->getRevokedRefreshToken('r-a'));
        self::assertNull($store->getRefreshToken('r-b'));
        $db->exec('DROP TRIGGER fail');
        $db->exec('CREATE TRIGGER fail BEFORE UPDATE ON udibo_tokens BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->revoke('a', Udibo\OAuth2\TokenTypeHint::AccessToken), RuntimeException::class);
        $db->exec('DROP TRIGGER fail');
        $db->exec('CREATE TRIGGER fail BEFORE UPDATE ON udibo_families BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->revokeFamily('family'), RuntimeException::class);
    }

    protected function users(): Udibo\OAuth2\Store\PdoUserService
    {
        return new Udibo\OAuth2\Store\PdoUserService($this->connection());
    }

    protected function clients(): Udibo\OAuth2\Store\PdoClientService
    {
        return new Udibo\OAuth2\Store\PdoClientService($this->connection(), $this->users());
    }

    private string $dsn;
    private ?string $file = null;
    private ManualClock $clock;

    protected function challengeNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }

    protected function challenges(): PdoPasskeyChallengeStore
    {
        return new PdoPasskeyChallengeStore($this->connection(), $this->clock);
    }

    protected function raceChallenges(#[\SensitiveParameter] string $id, int $workers): array
    {
        $rows = $this->race($workers, [$this->dsn, $id, 'challenge', null, null]);
        return array_map(static fn($row) => $row === null ? null : new PasskeyChallenge($row->challenge, PasskeyCeremonyKind::from($row->ceremony), $row->rpId, new DateTimeImmutable($row->expiresAt), $row->userId), $rows);
    }

    public function testMalformedPrincipalRecords(): void
    {
        $this->registerClient(new Secret('correct'));
        $this->registerOwner();
        $db = $this->connection();
        $payload = $db->query("SELECT payload FROM udibo_principals WHERE kind = 'c'")->fetchColumn();
        $update = $db->prepare("UPDATE udibo_principals SET payload = ? WHERE kind = 'c'");
        foreach (['grants' => [false], 'redirectUris' => [1], 'dpopBoundAccessTokens' => 'false', 'idTokenSignedResponseAlg' => []] as $field => $bad) {
            $record = json_decode($payload, flags: JSON_THROW_ON_ERROR);
            $record->{$field} = $bad;
            $update->execute([json_encode($record, JSON_THROW_ON_ERROR)]);
            $this->reject(fn() => $this->clients()->get('client-1'), UnexpectedValueException::class);
        }
        $update->execute([$payload]);
        $db->exec("UPDATE udibo_principals SET credential = NULL WHERE kind = 'c'");
        $this->reject(fn() => $this->clients()->getAuthenticated('client-1'), UnexpectedValueException::class);
        $db->exec("UPDATE udibo_principals SET payload = '{\"id\":\"different\",\"username\":\"user1\"}' WHERE kind = 'u'");
        self::assertNull($this->users()->getAuthenticated('user1', 'correct'));
        $db->exec("UPDATE udibo_principals SET payload = '{}' WHERE kind = 'u'");
        $this->reject(fn() => $this->users()->get('u1'), UnexpectedValueException::class);
    }

    public function testPrincipalInsertFailures(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/principals.sql'));
        $users = new PdoUserService($db);
        $clients = new PdoClientService($db, $users);
        $db->exec('CREATE TRIGGER fail BEFORE INSERT ON udibo_principals BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $clients->add(new ClientRegistration('client'), ownerUserId: ''), InvalidArgumentException::class);
        $this->reject(fn() => $clients->add(new ClientRegistration('client')), RuntimeException::class);
        $this->reject(fn() => $users->add(new User('user', 'test'), new Secret('password')), RuntimeException::class);
    }

    public function testChallengeRollback(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/challenges.sql'));
        $store = new PdoPasskeyChallengeStore($db, $this->clock);
        $id = 'one';
        self::assertNull($store->take('[REDACTED]'));
        $db->exec('CREATE TRIGGER fail BEFORE INSERT ON udibo_challenges BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->put($id, $this->fixtureChallenge()), RuntimeException::class);
        $db->exec('DROP TRIGGER fail');
        $store->put($id, $this->fixtureChallenge());
        $db->exec('CREATE TRIGGER fail BEFORE DELETE ON udibo_challenges BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->take($id), RuntimeException::class);
        self::assertFalse($db->inTransaction());
        $db->exec('DROP TRIGGER fail');
        foreach (['{}', '{"challenge":"0","ceremony":"authentication","rpId":"rp","userId":null,"expiresAt":"tomorrow"}'] as $payload) {
            $store->put($id, $this->fixtureChallenge());
            $db->prepare('UPDATE udibo_challenges SET payload = ?')->execute([$payload]);
            $this->reject(fn() => $store->take($id), UnexpectedValueException::class);
        }
    }

    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@123'));
        $this->dsn = getenv('WINDOW_TEST_DSN') ?: 'sqlite:' . ($this->file = tempnam(sys_get_temp_dir(), 'udibo-'));
        $connection = $this->connection();
        if ($this->file === null) {
            $name = $connection->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? 'DATABASE()' : 'current_database()';
            self::assertSame('udibo_php_contract_test', $connection->query("SELECT $name")->fetchColumn());
        }
        foreach (['bff-sessions', 'auth-requests', 'codes', 'devices', 'lockout', 'otp', 'mfa', 'passkeys', 'identity-sessions', 'identity-users', 'token-flows'] as $schema) {
            $connection->exec(file_get_contents(__DIR__ . "/../schema/$schema.sql"));
        }
        foreach (['udibo_bff_sessions', 'udibo_requests', 'udibo_request_clients', 'udibo_codes', 'udibo_devices', 'udibo_lockouts', 'udibo_identity_keys', 'udibo_identity_users', 'udibo_flow_tokens', 'udibo_flow_pairs', 'udibo_identity_sessions', 'udibo_passkeys', 'udibo_passkey_owners', 'udibo_mfa', 'udibo_otp', 'udibo_otp_pairs'] as $table) {
            $connection->exec("DELETE FROM $table");
        }
        $tokensSchema = file_get_contents(__DIR__ . '/../schema/tokens.sql');
        if ($this->file === null) {
            $schemaName = $connection->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? 'DATABASE()' : 'current_schema()';
            $exists = $connection->query("SELECT 1 FROM information_schema.tables WHERE table_schema = $schemaName AND table_name = 'udibo_tokens'")->fetchColumn();
            if ($exists === false) {
                $connection->exec($tokensSchema);
            }
            if ($connection->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql') {
                if ($connection->query("SHOW INDEX FROM udibo_tokens WHERE Key_name = 'reject_next'")->fetchColumn() !== false) {
                    $connection->exec('DROP INDEX reject_next ON udibo_tokens');
                }
            } else {
                $connection->exec('DROP INDEX IF EXISTS reject_next');
            }
            $connection->exec('DELETE FROM udibo_tokens');
            $connection->exec('DELETE FROM udibo_families');
        } else {
            $connection->exec($tokensSchema);
        }
        foreach (['principals', 'windows', 'challenges'] as $schema) {
            $connection->exec(file_get_contents(__DIR__ . "/../schema/$schema.sql"));
        }
        if ($this->file === null) {
            // This variable names a disposable test database.
            foreach (['udibo_principals', 'udibo_windows', 'udibo_challenges'] as $table) {
                $connection->exec("DELETE FROM $table");
            }
        }
    }

    protected function tearDown(): void
    {
        if ($this->file !== null) {
            unlink($this->file);
        }
    }

    private function connection(): PDO
    {
        return new PDO($this->dsn, getenv('WINDOW_DB_USER') ?: null, getenv('WINDOW_DB_PASSWORD') ?: null);
    }

    protected function replayStore(): PdoWindowStore
    {
        return new PdoWindowStore($this->connection(), $this->clock);
    }

    protected function replayNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }

    protected function rateStore(): PdoWindowStore
    {
        return $this->replayStore();
    }

    protected function raceSpends(string $key, DateTimeImmutable $expiry, int $workers): array
    {
        return $this->race($workers, [$this->dsn, $key, $expiry->format(DATE_ATOM), null, null]);
    }

    protected function raceIncrements(string $key, int $windowMs, int $nowMs, int $workers): array
    {
        return $this->race($workers, [$this->dsn, $key, null, $windowMs, $nowMs]);
    }

    private function race(int $workers, array $input): array
    {
        $children = [];
        $results = [];
        try {
            for ($i = 0; $i < $workers; ++$i) {
                $child = proc_open([PHP_BINARY, __DIR__ . '/window-worker.php'], [['pipe', 'r'], ['pipe', 'w'], STDERR], $pipes);
                self::assertIsResource($child);
                $children[] = [$child, ...$pipes];
                stream_set_timeout($pipes[1], 30);
                fwrite($pipes[0], json_encode([...$input, $i], JSON_THROW_ON_ERROR) . "\n");
            }
            foreach ($children as [, , $output]) {
                self::assertSame("ready\n", fgets($output));
            }
            foreach ($children as [, $pipe]) {
                fwrite($pipe, "go\n");
            }
            foreach ($children as [, , $output]) {
                $results[] = json_decode(fgets($output), flags: JSON_THROW_ON_ERROR);
            }
        } finally {
            foreach ($children as [$child, $pipe, $output]) {
                fclose($pipe);
                fclose($output);
                $statuses[] = proc_close($child);
            }
        }
        self::assertSame(array_fill(0, $workers, 0), $statuses);
        return $results;
    }

    public function testRaceAfterClosingExpiredWriter(): void
    {
        $this->replayStore()->spend('key', $this->clock->now()->modify('-1 second'));
        $expiry = $this->clock->now()->modify('+60 seconds');
        self::assertCount(1, array_filter($this->raceSpends('key', $expiry, 2)));
        self::assertFalse($this->replayStore()->spend('key', $expiry));
    }

    public function testConnectionModeAndRollback(): void
    {
        $db = $this->connection();
        $store = new PdoWindowStore($db, $this->clock);
        $store->spend('dead', $this->clock->now());
        $store->increment('dead', 10, 1);
        $store->prune(2);
        self::assertSame(1, (int) $db->query('SELECT COUNT(*) FROM udibo_windows')->fetchColumn());
        $store->prune(11);
        self::assertSame(0, (int) $db->query('SELECT COUNT(*) FROM udibo_windows')->fetchColumn());
        $db->beginTransaction();
        $this->reject(static fn() => $store->increment('a', 1, 1), LogicException::class);
        self::assertTrue($db->inTransaction());
        $db->rollBack();
        $this->reject(static fn() => $store->increment('a', 0, 1), InvalidArgumentException::class);
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
        $this->reject(fn() => $store->spend('one', $this->clock->now()), LogicException::class);
        $this->reject(fn() => new PdoWindowStore($db, $this->clock), InvalidArgumentException::class);
        $db = new PDO('sqlite::memory:');
        $this->reject(fn() => (new PdoWindowStore($db, $this->clock))->increment('a', 1, 1), PDOException::class);
        self::assertFalse($db->inTransaction());
    }

    public function testNontransactionalEngine(): void
    {
        $db = new class ('sqlite::memory:') extends PDO {
            public function getAttribute(int $attribute): mixed
            {
                return $attribute === PDO::ATTR_DRIVER_NAME ? 'mysql' : parent::getAttribute($attribute);
            }

            public function prepare(string $query, array $options = []): PDOStatement|false
            {
                return parent::prepare("SELECT 'MyISAM' WHERE ? IS NOT NULL");
            }
        };
        $this->reject(fn() => new PdoWindowStore($db, $this->clock), InvalidArgumentException::class);
    }

    public function testSqliteWriteFailure(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/windows.sql'));
        $store = new PdoWindowStore($db, $this->clock);
        $expiry = $this->clock->now()->modify('+60 seconds');
        foreach (["RAISE(ABORT, 'test')", 'RAISE(IGNORE)'] as $fault) {
            $db->exec("CREATE TRIGGER fail BEFORE UPDATE OF hits ON udibo_windows BEGIN SELECT $fault; END");
            $this->reject(fn() => $store->spend('one', $expiry), RuntimeException::class);
            self::assertFalse($db->inTransaction());
            $db->exec('DROP TRIGGER fail');
        }
        self::assertTrue($store->spend('one', $expiry));
        self::assertFalse($store->spend('one', $expiry));
    }

    private function reject(Closure $operation, string $exception): void
    {
        $this->refusal($operation, $exception);
    }

    protected function requestNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }

    protected function requests(): Udibo\OAuth2\Store\AuthRequestStorageInterface
    {
        return new Udibo\OAuth2\Store\PdoAuthRequestStorage($this->connection(), $this->clock, 'owner', new Secret(str_repeat('t', 32)));
    }

    protected function raceRequests(#[SensitiveParameter] array $states): array
    {
        $results = $this->race(count($states), [$this->dsn, $states, 'request', null, null]);
        return array_map(static fn(?string $result) => $result === null ? null : (new Udibo\OAuth2\Store\StoredAuthRequestRecord(new Secret($result)))->restore(), $results);
    }

    public function testCodeRowFaults(): void
    {
        $db = new PDO('sqlite::memory:');
        foreach (['tokens', 'codes'] as $schema) {
            $db->exec(file_get_contents(__DIR__ . "/../schema/$schema.sql"));
        }
        $tokens = new Udibo\OAuth2\Store\PdoTokenStore($db, $this->clients(), $this->users(), $this->clock);
        $codes = $tokens->authorizationCodes();
        $grant = $this->makeCode();
        $db->exec('CREATE TRIGGER skip BEFORE INSERT ON udibo_codes BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $codes->save($grant), RuntimeException::class);
        $db->exec('DROP TRIGGER skip');
        $codes->save($grant);
        $db->exec('CREATE TRIGGER skip BEFORE DELETE ON udibo_codes BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $tokens->exchangeCode('grant', $grant, $this->forExchange()), RuntimeException::class);
        self::assertNull($tokens->getToken('access'));
        self::assertNotNull($codes->get('grant'));
        $db->exec('DROP TRIGGER skip');
        $tokens->revokeFamily('family');
        $this->reject(fn() => $tokens->exchangeCode('grant', $grant, $this->pairFixture()), RuntimeException::class);
        self::assertNotNull($codes->get('grant'));
        $row = json_decode($db->query('SELECT payload FROM udibo_codes')->fetchColumn());
        unset($row->challenge);
        $update = $db->prepare('UPDATE udibo_codes SET payload = ?');
        $update->execute([json_encode($row)]);
        $this->reject(fn() => $codes->get('grant'), UnexpectedValueException::class);
        $row->user = 'missing';
        $update->execute([json_encode($row)]);
        self::assertNull($codes->get('grant'));
        $update->execute(['{}']);
        $this->reject(fn() => $codes->get('grant'), UnexpectedValueException::class);
    }

    public function testDeviceConfiguration(): void
    {
        $store = $this->tokens();
        $devices = $store->devices(90, 3);
        self::assertSame(90, $devices->lifetimeSeconds());
        self::assertSame(3, $devices->intervalSeconds());
        $this->reject(fn() => $store->devices(PHP_INT_MAX), InvalidArgumentException::class);
        $this->reject(fn() => $store->devices(0), InvalidArgumentException::class);
        $this->reject(fn() => Udibo\OAuth2\DeviceAuthorizationKey::device(''), InvalidArgumentException::class);
        $key = Udibo\OAuth2\DeviceAuthorizationKey::user('user');
        $this->reject(fn() => $devices->updateLastPolled($key, -1), InvalidArgumentException::class);
        $client = $this->deviceClient();
        $this->reject(fn() => new Udibo\OAuth2\DeviceAuthorization(new Secret('a'), new Secret('b'), $this->deviceNow(), $client, 1, authorized: true), InvalidArgumentException::class);
        $this->reject(fn() => $devices->save(new Udibo\OAuth2\DeviceAuthorization(new Secret('a'), new Secret('b'), $this->deviceNow(), $client, 1, authorized: true, user: new User($client->id, 'alias'))), InvalidArgumentException::class);
        $grant = $this->beginDevice();
        $this->reject(fn() => $devices->approve($key, new User($client->id, 'alias')), InvalidArgumentException::class);
        $this->reject(fn() => $devices->save($devices->getByDeviceCode('device')), InvalidArgumentException::class);
        self::assertSame(Udibo\OAuth2\Store\Claimed::AlreadyUsed, $store->exchangeDeviceCode(Secret::PLACEHOLDER, $grant, $this->deviceToken()));
    }

    public function testSuppressedDeviceWrites(): void
    {
        $db = new PDO('sqlite::memory:');
        foreach (['tokens', 'devices'] as $schema) {
            $db->exec(file_get_contents(__DIR__ . "/../schema/$schema.sql"));
        }
        $tokens = new Udibo\OAuth2\Store\PdoTokenStore($db, $this->clients(), $this->users(), $this->clock);
        $devices = $tokens->devices();
        $issued = $this->beginDevice();
        $devices->save($issued);
        $db->exec('CREATE TRIGGER skip BEFORE UPDATE ON udibo_devices BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $devices->approve($issued->key(), $this->deviceUser()), RuntimeException::class);
        self::assertFalse($devices->getByDeviceCode('device')->authorized);
        $db->exec('DROP TRIGGER skip');
        $db->exec('CREATE TRIGGER skip BEFORE DELETE ON udibo_devices BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $devices->revoke($issued->key()), RuntimeException::class);
        self::assertNotNull($devices->getByUserCode('user'));
        $db->exec('DROP TRIGGER skip');
        $db->exec("UPDATE udibo_devices SET user_hash = 'mismatch'");
        $this->reject(fn() => $devices->getByDeviceCode('device'), UnexpectedValueException::class);
        $db->exec("UPDATE udibo_devices SET payload = '{}'");
        $this->reject(fn() => $devices->getByDeviceCode('device'), UnexpectedValueException::class);
    }

    protected function lockouts(): Udibo\OAuth2\Store\LockoutStoreInterface
    {
        return new Udibo\OAuth2\Store\PdoLockoutStore($this->connection());
    }

    protected function raceLockouts(string $action, DateTimeImmutable $now): array
    {
        return $this->race(8, [$this->dsn, 'A', 'lockout', $action, Udibo\OAuth2\Store\Database::ms($now)]);
    }

    public function testLockoutAdapterFaults(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/lockout.sql'));
        $store = new Udibo\OAuth2\Store\PdoLockoutStore($db);
        $store->increment('a', $this->attemptTime());
        $db->exec('CREATE TRIGGER skip BEFORE UPDATE ON udibo_lockouts BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->increment('a', $this->attemptTime()), RuntimeException::class);
        self::assertSame(1, $store->get('a', $this->attemptTime())->failures);
        $db->exec('DROP TRIGGER skip');
        $db->exec("UPDATE udibo_lockouts SET failures = 'invalid'");
        $this->reject(fn() => $store->increment('a', $this->attemptTime()), UnexpectedValueException::class);
        self::assertFalse($db->inTransaction());
    }

    protected function otps(): Udibo\OAuth2\Store\OtpStoreInterface
    {
        return new Udibo\OAuth2\Store\PdoOtpStore($this->connection());
    }

    protected function raceOtps(string $id, string $operation): array
    {
        return $this->race(8, [$this->dsn, $id, 'otp', $operation, null]);
    }

    public function testEmailVerificationLayoutFrom010(): void
    {
        $store = $this->otps();
        $store->create(new Udibo\OAuth2\Store\OtpRecord(
            'test-id',
            'a@example.org',
            'verify',
            new Secret('digest'),
            new DateTimeImmutable('@1800'),
            0,
            5,
            new DateTimeImmutable('@120'),
        ));
        $payload = file_get_contents(__DIR__ . '/fixtures/email-verification-0.1.0.json');
        self::assertIsString($payload);
        self::assertSame(rtrim($payload, "\r\n"), $this->connection()->query('SELECT payload FROM udibo_otp')->fetchColumn());
        self::assertSame('test-id', $store->findActive('a@example.org', 'verify')->id);

        $store->create(new Udibo\OAuth2\Store\OtpRecord(
            'other-id',
            'a@example.org',
            'signin',
            new Secret('digest'),
            new DateTimeImmutable('@1800'),
            0,
            5,
            new DateTimeImmutable('@120'),
            'alice',
        ));
        self::assertSame('alice', $store->findActive('a@example.org', 'signin')->subject);
    }

    public function testOtpWriteFaults(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/otp.sql'));
        $store = new Udibo\OAuth2\Store\PdoOtpStore($db);
        $record = $this->delivery('id');
        $db->exec('CREATE TRIGGER skip BEFORE INSERT ON udibo_otp BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->create($record), RuntimeException::class);
        $db->exec('DROP TRIGGER skip');
        $store->create($record);
        $db->exec('CREATE TRIGGER skip BEFORE UPDATE ON udibo_otp BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->recordAttempt('id'), RuntimeException::class);
        self::assertFalse($db->inTransaction());
        $db->exec('DROP TRIGGER skip');
        $store->create($this->delivery('new', 1));
        $db->exec('CREATE TRIGGER partial BEFORE UPDATE ON udibo_otp WHEN OLD.sequence_no = 1 BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->consume('new'), RuntimeException::class);
        self::assertSame('new', $store->findActive($record->email, $record->purpose)->id);
        $db->exec('DROP TRIGGER partial');
        $db->exec('UPDATE udibo_otp SET issued_us = 0');
        $this->reject(fn() => $store->findActive($record->email, $record->purpose), UnexpectedValueException::class);
        $db->exec("UPDATE udibo_otp SET payload = '[]'");
        $this->reject(fn() => $store->findActive($record->email, $record->purpose), UnexpectedValueException::class);
    }

    protected function mfaStore(): Udibo\OAuth2\Store\MfaStoreInterface
    {
        return new Udibo\OAuth2\Store\PdoMfaStore($this->connection(), new Udibo\OAuth2\Secret(str_repeat('m', 32)));
    }

    protected function raceMfa(string $action, array $arguments): array
    {
        return $this->race(count($arguments), [$this->dsn,$arguments,'mfa',$action,null]);
    }

    public function testMfaStorageBoundaries(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/mfa.sql'));
        $this->reject(fn() => new Udibo\OAuth2\Store\PdoMfaStore($db, new Udibo\OAuth2\Secret('short')), InvalidArgumentException::class);
        $store = new Udibo\OAuth2\Store\PdoMfaStore($db, new Udibo\OAuth2\Secret(random_bytes(32)));
        $this->reject(fn() => $store->setRecoveryHashes('a', ['']), InvalidArgumentException::class);
        $this->reject(fn() => $store->setPendingTotp('a', new Udibo\OAuth2\Secret('')), InvalidArgumentException::class);
        $code = Udibo\OAuth2\Crypto\RecoveryCode::generate();
        $digest = Udibo\OAuth2\Crypto\RecoveryCode::hash($code);
        $store->setRecoveryHashes('a', [$digest]);
        self::assertSame(0, Udibo\OAuth2\Crypto\RecoveryCode::verify($code, $store->getRecoveryHashes('a')));
        $store->setPendingTotp('a', new Udibo\OAuth2\Secret('SENSITIVESEED'));
        $cipher = $db->query('SELECT payload FROM udibo_mfa')->fetchColumn();
        self::assertStringNotContainsString('SENSITIVESEED', $cipher);
        self::assertStringNotContainsString($digest, $cipher);
        $db->exec('CREATE TRIGGER partial BEFORE UPDATE ON udibo_mfa WHEN NEW.payload != OLD.payload BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->consumeRecoveryHash('a', $digest), RuntimeException::class);
        self::assertSame([$digest], $store->getRecoveryHashes('a'));
        $db->exec('DROP TRIGGER partial');
        $db->prepare('UPDATE udibo_mfa SET user_key = ?')->execute([hash('sha256', 'b')]);
        $this->reject(fn() => $store->getTotp('b'), UnexpectedValueException::class);
        $db->exec("UPDATE udibo_mfa SET payload = 'x'");
        $this->reject(fn() => $store->getTotp('b'), UnexpectedValueException::class);
    }

    public function testMfaLargeWrite(): void
    {
        $store = $this->mfaStore();
        $store->setRecoveryHashes('alice', ['first']);
        $large = array_fill(0, 600, str_repeat('a', 64));
        if ($this->connection()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql') {
            $this->reject(fn() => $store->setRecoveryHashes('alice', $large), LengthException::class);
            self::assertSame(['first'], $store->getRecoveryHashes('alice'));
        } else {
            $store->setRecoveryHashes('alice', $large);
            self::assertSame($large, $store->getRecoveryHashes('alice'));
        }
    }

    protected function passkeys(): Udibo\OAuth2\Store\PasskeyStoreInterface
    {
        return new Udibo\OAuth2\Store\PdoPasskeyStore($this->connection());
    }

    protected function racePasskeys(string $action): array
    {
        return $this->race(8, [$this->dsn,null,'passkeys',$action,null]);
    }

    public function testPdoPasskeyDifferentOwnersRace(): void
    {
        $results = array_count_values($this->race(8, [$this->dsn,null,'passkeys','owners',null]));
        self::assertSame(1, $results['added']);
        self::assertSame(7, $results['duplicate']);
    }

    public function testPdoPasskeyRowCountAndCorruption(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/passkeys.sql'));
        $store = new Udibo\OAuth2\Store\PdoPasskeyStore($db);
        $db->exec('CREATE TRIGGER skip BEFORE INSERT ON udibo_passkeys BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->addPasskey($this->credentialFixture(), 25), RuntimeException::class);
        self::assertFalse($db->inTransaction());
        $db->exec('DROP TRIGGER skip');
        $store->addPasskey($this->credentialFixture(), 25);
        $use = new Udibo\OAuth2\Store\PasskeyUse(0, 0, true, new DateTimeImmutable('@100'));
        self::assertTrue($store->recordUse('cred-a', $use));
        self::assertTrue($store->recordUse('cred-a', $use));
        self::assertTrue($store->renamePasskey('user-1', 'cred-a', 'Laptop'));
        $db->exec("UPDATE udibo_passkeys SET payload = '[]'");
        $this->reject(fn() => $store->findPasskey('cred-a'), UnexpectedValueException::class);
    }

    public function testBoundedMariaDbRetries(): void
    {
        $attempts = 0;
        $operation = static function () use (&$attempts): never {
            ++$attempts;
            $error = new PDOException('Record changed');
            $error->errorInfo = ['HY000', 1020];
            throw $error;
        };
        $this->reject(fn() => Udibo\OAuth2\Store\Database::retry('mysql', $operation), PDOException::class);
        self::assertSame(4, $attempts);
        $this->reject(fn() => Udibo\OAuth2\Store\Database::retry('pgsql', $operation), PDOException::class);
        self::assertSame(5, $attempts);
    }

    protected function addIdentitySession(string $userId, Udibo\OAuth2\Identity\SessionSummary $session, DateTimeImmutable $expires, ?DateTimeImmutable $idle = null): void
    {
        $this->identitySessions()->add($userId, $session, $expires, $idle);
    }

    protected function liveIdentitySession(string $userId, string $id): bool
    {
        return $this->identitySessions()->isLive($userId, $id);
    }

    protected function identitySessions(): Udibo\OAuth2\Store\PdoIdentitySessionService
    {
        return new Udibo\OAuth2\Store\PdoIdentitySessionService($this->connection(), $this->clock);
    }

    protected function raceSessionRevocation(): array
    {
        return $this->race(8, [$this->dsn,'alice','identity-session',null,null]);
    }

    public function testIdentitySessionWriteFailure(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/identity-sessions.sql'));
        $store = new Udibo\OAuth2\Store\PdoIdentitySessionService($db, $this->clock);
        $session = new Udibo\OAuth2\Identity\SessionSummary('id', $this->clock->now(), $this->clock->now());
        $db->exec('CREATE TRIGGER skip BEFORE INSERT ON udibo_identity_sessions BEGIN SELECT RAISE(IGNORE); END');
        $this->reject(fn() => $store->add('alice', $session, new DateTimeImmutable('@150')), RuntimeException::class);
        $db->exec('DROP TRIGGER skip');
        $store->add('alice', $session, new DateTimeImmutable('@150'));
        $db->exec("UPDATE udibo_identity_sessions SET summary = '[]'");
        $this->reject(fn() => $store->listByUser('alice'), UnexpectedValueException::class);
    }

    private IdentityFault $identityFault;

    protected function identityUsers(): Udibo\OAuth2\Store\PdoIdentityUserStore
    {
        $db = $this->connection();
        $db->setAttribute(PDO::ATTR_STATEMENT_CLASS, [FailingIdentityStatement::class,[$this->identityFault ??= new IdentityFault()]]);
        return new Udibo\OAuth2\Store\PdoIdentityUserStore($db, $this->clock, new Udibo\OAuth2\Secret(str_repeat('u', 32)));
    }

    protected function failIdentityReset(string $step): void
    {
        $this->identityFault->step = $step;
    }

    protected function raceIdentityUpgrade(string $userId, ?Udibo\OAuth2\Identity\PasswordCredential $expected, array $candidates): array
    {
        $encode = static fn($c) => [$c->hash->expose(),$c->salt,$c->params->algorithm,$c->params->iterations];
        return $this->race(count($candidates), [$this->dsn,$userId,'identity-upgrade',$expected === null ? null : $encode($expected),array_map($encode, $candidates)]);
    }

    public function testIdentityUserStorageIntegrity(): void
    {
        $db = $this->connection();
        $this->reject(fn() => new Udibo\OAuth2\Store\PdoIdentityUserStore($db, $this->clock, new Udibo\OAuth2\Secret('bad')), InvalidArgumentException::class);
        $store = $this->identityUsers();
        $id = $this->newIdentity()->id();
        $this->newIdentity(2);
        $this->reject(fn() => $this->newIdentity(), Udibo\OAuth2\Identity\IdentityError::class);
        $this->reject(fn() => $store->changeEmail($id, $this->identityProfile(2)['email']), Udibo\OAuth2\Identity\IdentityError::class);
        self::assertSame($id, $store->findByEmail($this->identityProfile(1)['email'])?->id());
        self::assertFalse($store->replaceCredential($id, null, $this->updatedPassword()));
        self::assertSame(0, (int) $db->query('SELECT SUM(revision) FROM udibo_identity_users')->fetchColumn());
        self::assertFalse($store->replaceCredential('absent', null, $this->updatedPassword()));
        $store->markEmailVerified('absent');
        $this->reject(fn() => $store->changeEmail('absent', 'mail@example.invalid'), OutOfBoundsException::class);
        $this->reject(fn() => $store->setCredential('absent', $this->updatedPassword()), RuntimeException::class);
        $db->exec('UPDATE udibo_identity_users SET imported = native_data');
        $this->reject(fn() => $store->getLegacyCredential($id), UnexpectedValueException::class);
        $db->exec("UPDATE udibo_identity_users SET profile = '[]', native_data = 'x'");
        $this->reject(fn() => $store->getCredential($id), UnexpectedValueException::class);
        $this->reject(fn() => $store->findByIdentifier('account1'), UnexpectedValueException::class);
    }

    protected function tokenFlows(): Udibo\OAuth2\Store\PdoTokenFlowStore
    {
        return new Udibo\OAuth2\Store\PdoTokenFlowStore($this->connection(), new Udibo\OAuth2\Secret(str_repeat('f', 32)));
    }

    protected function raceTokenFlows(string $operation, array $hashes): array
    {
        return $this->race(count($hashes), [$this->dsn,$hashes,'flow',$operation,null]);
    }

    public function testTokenFlowSqlFaults(): void
    {
        $db = new PDO('sqlite::memory:');
        $db->exec(file_get_contents(__DIR__ . '/../schema/token-flows.sql'));
        $this->reject(fn() => new Udibo\OAuth2\Store\PdoTokenFlowStore($db, new Udibo\OAuth2\Secret('short')), InvalidArgumentException::class);
        $store = new Udibo\OAuth2\Store\PdoTokenFlowStore($db, new Udibo\OAuth2\Secret(random_bytes(32)));
        $store->save($this->linkFixture('old'));
        foreach (['INSERT','DELETE'] as $op) {
            $db->exec("CREATE TRIGGER skip BEFORE $op ON udibo_flow_tokens BEGIN SELECT RAISE(IGNORE); END");
            $this->reject(fn() => $store->replacePending($this->linkFixture('new')), RuntimeException::class);
            self::assertNotNull($store->get('old'));
            self::assertNull($store->get('new'));
            $db->exec('DROP TRIGGER skip');
        }
        $db->exec("UPDATE udibo_flow_tokens SET payload = 'broken'");
        $this->reject(fn() => $store->get('old'), UnexpectedValueException::class);
    }
}
