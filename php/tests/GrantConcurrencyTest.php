<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use Nyholm\Psr7\{ServerRequest,Factory\Psr17Factory};
use Psr\Http\Message\ResponseInterface;
use Udibo\OAuth2\{Token,RefreshToken,AuthorizationCode,ClientRegistration,DeviceAuthorization,GrantType,Pkce,Secret,User};
use Udibo\OAuth2\Store\{PdoTokenRows,Claimed,Exchanged,MemoryTokenRows,TokenRowsInterface,ReferenceTokenStore,StoredAuthorizationCode,StoredDevice,StoredToken,TokenIndex,MemoryUserService,MemoryClientService};
use Udibo\OAuth2\Server\{AuthorizationCodeGrant,AuthorizationServer,RefreshTokenGrant,ServerServices};
use Udibo\OAuth2\Testing\ManualClock;

/** Observe the real claim-to-insert boundary without adding any locks. */
final class GrantTestRows implements TokenRowsInterface
{
    public bool $notify = false;
    public bool $before = false;
    public bool $hold = false;
    public function __construct(private TokenRowsInterface $rows) {}
    public function atomic(#[SensitiveParameter] Closure $operation): mixed
    {
        if ($this->notify) {
            $this->notify = false;
            fwrite(STDOUT, "attempt\n");
        }
        if ($this->before) {
            $this->before = false;
            Fiber::suspend('before write');
        }
        return $this->rows->atomic($operation);
    }
    public function matching(TokenIndex $index, string $hash): array
    {
        return $this->rows->matching($index, $hash);
    }
    public function insert(StoredToken $token, bool $live): void
    {
        if ($this->hold) {
            $this->hold = false;
            Fiber::suspend('after claim');
        }
        $this->rows->insert($token, $live);
    }
    public function retire(string $accessHash, ?DateTimeImmutable $rotatedAt = null, ?StoredToken $linked = null): bool
    {
        return $this->rows->retire($accessHash, $rotatedAt, $linked);
    }
    public function forgetCode(string $hash): void
    {
        $this->rows->forgetCode($hash);
    }
    public function familyBlocked(string $key, bool $block = false): bool
    {
        return $this->rows->familyBlocked($key, $block);
    }
    public function code(string $hash): ?string
    {
        return $this->rows->code($hash);
    }
    public function saveCode(StoredAuthorizationCode $code): void
    {
        $this->rows->saveCode($code);
    }
    public function claimCode(string $hash): bool
    {
        return $this->rows->claimCode($hash);
    }
    public function device(string $hash, bool $byUserCode): ?StoredDevice
    {
        return $this->rows->device($hash, $byUserCode);
    }
    public function saveDevice(StoredDevice $device, bool $update = false): void
    {
        $this->rows->saveDevice($device, $update);
    }
    public function claimDevice(string $hash, bool $byUserCode): bool
    {
        return $this->rows->claimDevice($hash, $byUserCode);
    }
}
final readonly class GrantTestStore extends ReferenceTokenStore
{
    public function __construct(GrantTestRows $rows, MemoryClientService $clients, MemoryUserService $users, ManualClock $clock)
    {
        parent::__construct($rows, $clients, $users, $clock);
    }
    public function attempt(GrantType $type, #[SensitiveParameter] Secret $parent, #[SensitiveParameter] Secret $access, #[SensitiveParameter] Secret $refresh, ClientRegistration $client, User $user, ManualClock $clock): bool
    {
        $value = $parent->expose();
        $record = match ($type) {
            GrantType::AuthorizationCode => $this->authorizationCodes()->get($value),
            GrantType::DeviceCode => $this->devices()->getByDeviceCode($value),
            GrantType::RefreshToken => $this->getRefreshToken($value),
        };
        if ($record === null) {
            throw new LogicException('Missing committed parent');
        }
        $token = new Token($access, $client, $user, $clock->now()->modify('+1 hour'));
        $pair = new RefreshToken($token, $refresh, $clock->now()->modify('+1 day'), $record->familyId ?? bin2hex(random_bytes(20)), $clock->now());
        if ($type === GrantType::RefreshToken) {
            return $this->rotate($record, $pair) !== null;
        }
        $answer = $type === GrantType::DeviceCode ? $this->exchangeDeviceCode($value, $record, $pair) : $this->exchangeCode($value, $record, $pair);
        if ($answer instanceof Exchanged) {
            return true;
        }
        if ($answer !== Claimed::AlreadyUsed) {
            throw new LogicException('Expected AlreadyUsed');
        }
        return false;
    }
}
final class GrantCandidates implements Udibo\OAuth2\TokenGeneratorInterface
{
    public array $access = [];
    public array $refresh = [];
    private Udibo\OAuth2\OpaqueTokenGenerator $inner;
    public function __construct()
    {
        $this->inner = new Udibo\OAuth2\OpaqueTokenGenerator();
    }
    public function generateAccessToken(Udibo\OAuth2\AccessTokenRequest $request): Secret
    {
        return $this->access[] = $this->inner->generateAccessToken($request);
    }
    public function generateRefreshToken(Udibo\OAuth2\RefreshTokenRequest $request): Secret
    {
        return $this->refresh[] = $this->inner->generateRefreshToken($request);
    }
}

final class GrantConcurrencyTest extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\GrantConcurrencyContract;
    private GrantTestRows $rows;
    private GrantTestStore $store;
    private AuthorizationServer $server;
    private ClientRegistration $client;
    private ManualClock $clock;
    private Secret $verifier;
    private User $user;
    private int $events = 0;
    private ?string $file = null;

    private GrantTestRows $otherRows;
    private GrantTestStore $otherStore;
    private AuthorizationServer $otherServer;
    private bool $independent;
    private function connection(): PDO
    {
        $dsn = getenv('WINDOW_TEST_DSN') ?: 'sqlite:' . $this->file;
        $db = new PDO($dsn, getenv('WINDOW_DB_USER') ?: null, getenv('WINDOW_DB_PASSWORD') ?: null);
        $type = $db->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($type !== 'sqlite') {
            $name = $type === 'mysql' ? 'DATABASE()' : 'current_database()';
            self::assertSame('udibo_php_contract_test', $db->query("SELECT $name")->fetchColumn());
            $db->exec($type === 'mysql' ? 'SET SESSION innodb_lock_wait_timeout=2' : "SET lock_timeout='2s'");
        }
        return $db;
    }
    protected function tearDown(): void
    {
        if ($this->file !== null) {
            unlink($this->file);
        }
    }
    private GrantCandidates $candidates;
    protected function grantCandidates(): array
    {
        return [$this->candidates->access, $this->candidates->refresh];
    }
    protected function prepareRace(bool $independent): void
    {
        $this->candidates = new GrantCandidates();
        $users = new MemoryUserService();
        $this->user = new User('test', 'test');
        $users->add($this->user, new Secret('fixture'));
        $clients = new MemoryClientService($users);
        $this->client = new ClientRegistration('app', [GrantType::AuthorizationCode,GrantType::DeviceCode,GrantType::RefreshToken], ['https://app.example/cb']);
        $clients->add($this->client);
        $this->clock = new ManualClock(new DateTimeImmutable());
        $this->verifier = Pkce::generateVerifier();
        $this->independent = $independent;
        if ($independent && !getenv('WINDOW_TEST_DSN')) {
            // SQLite serializes all writes. Exercise unrelated progress on memory and on both row-locking database jobs.
            $left = $right = new MemoryTokenRows();
        } else {
            if (!getenv('WINDOW_TEST_DSN')) {
                $this->file = tempnam(sys_get_temp_dir(), 'grant');
            }
            $db = $this->connection();
            $schemas = ['codes','devices'];
            if ($this->file === null) {
                $schema = $db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? 'DATABASE()' : 'current_schema()';
                $installed = $db->query("SELECT 1 FROM information_schema.tables WHERE table_schema = $schema AND table_name = 'udibo_tokens'")->fetchColumn();
            }
            if ($this->file !== null || $installed === false) {
                $schemas[] = 'tokens';
            }
            foreach ($schemas as $name) {
                $db->exec(file_get_contents(__DIR__ . "/../schema/$name.sql"));
            }
            foreach (['udibo_tokens','udibo_codes','udibo_devices','udibo_families'] as $name) {
                $db->exec("DELETE FROM $name");
            }
            $left = new PdoTokenRows($db);
            $right = new PdoTokenRows($this->connection());
        }
        $this->rows = new GrantTestRows($left);
        $this->otherRows = new GrantTestRows($right);
        $this->store = new GrantTestStore($this->rows, $clients, $users, $this->clock);
        $this->otherStore = new GrantTestStore($this->otherRows, $clients, $users, $this->clock);
        $this->server = $this->serverFor($clients, $this->store);
        $this->otherServer = $this->serverFor($clients, $this->otherStore);
    }
    private function serverFor(MemoryClientService $clients, GrantTestStore $store): AuthorizationServer
    {
        $f = new Psr17Factory();
        return new AuthorizationServer(new ServerServices(
            'https://issuer.example',
            $clients,
            $store,
            $this->clock,
            authorizationCode: new AuthorizationCodeGrant($store->authorizationCodes(), fn() => $this->user, static fn() => true),
            refreshToken: new RefreshTokenGrant(onReuse: function () {
                ++$this->events;
            }),
            generator: $this->candidates,
            devices: $store->devices(),
        ), $f, $f);
    }
    protected function seedGrant(GrantType $type): Secret
    {
        $code = new Secret(bin2hex(random_bytes(24)));
        $expires = $this->clock->now()->modify('+5 minutes');
        if ($type === GrantType::DeviceCode) {
            $this->store->devices()->save(new DeviceAuthorization($code, new Secret('BCDFGHJK'), $expires, $this->client, 5, authorized: true, user: $this->user));
        } else {
            $this->store->authorizationCodes()->save(new AuthorizationCode($code, $expires, $this->client, $this->user, redirectUri: 'https://app.example/cb', challenge: Pkce::challenge($this->verifier), challengeMethod: 'S256'));
            if ($type === GrantType::RefreshToken) {
                $refresh = $this->issuedCredentials($this->redeemGrant(GrantType::AuthorizationCode, $code))[1];

                return $refresh;
            }
        }
        return $code;
    }
    protected function redeemGrant(GrantType $type, #[SensitiveParameter] Secret $value): ResponseInterface
    {
        if ($type === GrantType::DeviceCode) {
            // Allow polling so both requests reach the atomic device claim.
            $this->clock->advance(5);
        }
        $form = ['client_id' => 'app','grant_type' => $type->value] + match ($type) {
            GrantType::AuthorizationCode => ['code' => $value->expose(),'code_verifier' => $this->verifier->expose(),'redirect_uri' => 'https://app.example/cb'],
            GrantType::RefreshToken => ['refresh_token' => $value->expose()],
            GrantType::DeviceCode => ['device_code' => $value->expose()],
        };
        return $this->server->handle(new ServerRequest('POST', 'https://issuer.example/token', ['Content-Type' => 'application/x-www-form-urlencoded'], http_build_query($form)));
    }
    protected function liveParent(GrantType $type, #[SensitiveParameter] Secret $parent): bool
    {
        $value = $parent->expose();
        return match ($type) {
            GrantType::AuthorizationCode => $this->store->authorizationCodes()->get($value) !== null,
            GrantType::DeviceCode => $this->store->devices()->getByDeviceCode($value) !== null,
            GrantType::RefreshToken => $this->liveRefresh($parent),
        };
    }
    protected function claimParent(GrantType $type, #[SensitiveParameter] Secret $parent, #[SensitiveParameter] Secret $access, #[SensitiveParameter] Secret $refresh): bool
    {
        if ($this->store !== $this->otherStore) {
            return $this->store->attempt($type, $parent, $access, $refresh, $this->client, $this->user, $this->clock);
        }
        $process = proc_open([PHP_BINARY,__DIR__ . '/grant-worker.php'], [['pipe','r'],['pipe','w'],STDERR], $pipes);
        self::assertIsResource($process);
        try {
            fwrite($pipes[0], json_encode([$this->file,$this->clock->now()->format(DATE_ATOM),$type->value,$parent->expose(),$access->expose(),$refresh->expose()], JSON_THROW_ON_ERROR));
            fclose($pipes[0]);
            stream_set_timeout($pipes[1], 10);
            self::assertSame("attempt\n", fgets($pipes[1]));
            // The other process can now attempt the same write. Release a blocked
            // writer after a bounded wait, then inspect its actual store result.
            $read = [$pipes[1]];
            $write = $except = null;
            $ready = stream_select($read, $write, $except, 0, 100000);
            self::assertNotFalse($ready);
            if ($ready === 0) {
                Fiber::suspend('before write');
            }
            $reply = fgets($pipes[1]);
            self::assertContains($reply, ["lost\n","won\n"]);
            return $reply === "won\n";
        } finally {
            fclose($pipes[1]);
            self::assertSame(0, proc_close($process));
        }
    }
    protected function interleaveGrants(Closure $first, Closure $second, bool $before): array
    {
        $one = new Fiber($first);
        $two = new Fiber($second);
        $this->rows->before = $before;
        $this->rows->hold = !$before;
        self::assertSame($before ? 'before write' : 'after claim', $one->start());
        $store = $this->store;
        $server = $this->server;
        $this->store = $this->otherStore;
        $this->server = $this->otherServer;
        // Transactions use separate handles. Read the committed parent while the
        // first writer is paused, then yield before issuing the contending write.
        $this->otherRows->before = !$this->independent && !$before;
        $barrier = $two->start();
        $early = $two->isTerminated();
        if (!$early) {
            self::assertSame('before write', $barrier);
        }
        $this->store = $store;
        $this->server = $server;
        $one->resume();
        if (!$early) {
            $two->resume();
        }
        return [$one->getReturn(),$two->getReturn(),$early];
    }
    protected function liveAccess(#[SensitiveParameter] Secret $value): bool
    {
        return $this->store->getToken($value->expose()) !== null;
    }
    protected function liveRefresh(#[SensitiveParameter] Secret $value): bool
    {
        return $this->store->getRefreshToken($value->expose()) !== null;
    }
    protected function reuseEvents(): int
    {
        return $this->events;
    }
}
