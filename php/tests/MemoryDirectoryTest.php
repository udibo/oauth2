<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientRegistration, Secret, User};
use Udibo\OAuth2\Store\{MemoryClientService, MemoryUserService};

require_once __DIR__ . '/MemoryContractConditions.php';
require_once __DIR__ . '/DirectoryFixtures.php';
require_once __DIR__ . '/TokenFixtures.php';
require_once __DIR__ . '/LockoutWorkers.php';

require_once __DIR__ . '/IdentityFixture.php';

final class MemoryDirectoryTest extends TestCase
{
    use DirectoryFixtures;
    use MemoryContractConditions;
    use TokenFixtures;
    use Udibo\OAuth2\Testing\Contract\DeviceCodeExchangeContract;
    use Udibo\OAuth2\Testing\Contract\CodeExchangeContract;
    use Udibo\OAuth2\Testing\Contract\TokenStoreContract;

    use Udibo\OAuth2\Testing\Contract\AuthRequestStorageContract;

    use Udibo\OAuth2\Testing\Contract\LockoutStoreContract;

    use Udibo\OAuth2\Testing\Contract\OtpStoreContract;
    use Udibo\OAuth2\Testing\Contract\MfaStoreContract;
    use Udibo\OAuth2\Testing\Contract\PasskeyStoreContract;
    use Udibo\OAuth2\Testing\Contract\ListableSessionServiceContract;
    use Udibo\OAuth2\Testing\Contract\TokenFlowStoreContract;
    use IdentityFixture;

    protected function raceDecisions(string $action, int $workers): array
    {
        return $this->runFibers($workers, function (int $index) use ($action) {
            $key = $index % 2 === 0 ? Udibo\OAuth2\DeviceAuthorizationKey::device('device') : Udibo\OAuth2\DeviceAuthorizationKey::user('user');
            if ($action === 'claim' || ($action === 'mixed' && $index === 0)) {
                return $this->devices()->revoke($key);
            }
            try {
                return $this->devices()->approve($key, $this->deviceUser($index + 1))->authorized;
            } catch (DomainException) {
                return false;
            }
        });
    }

    protected function raceDeviceExchanges(int $workers): array
    {
        $record = $this->devices()->getByDeviceCode('device');
        return $this->runFibers($workers, fn(int $i) => $this->tokens->exchangeDeviceCode('device', $record, $this->deviceToken("device-access-$i")) instanceof Udibo\OAuth2\Store\Exchanged);
    }

    public function testDuplicateDeviceCode(): void
    {
        $this->beginDevice();
        $this->expectException(RuntimeException::class);
        $this->beginDevice();
    }

    protected function raceCodeClaims(#[SensitiveParameter] string $code, int $workers): array
    {
        return $this->runFibers($workers, fn() => $this->codes()->revoke($code));
    }

    protected function raceExchanges(#[SensitiveParameter] string $code, int $workers): array
    {
        $record = $this->codes()->get($code);
        return $this->runFibers($workers, fn(int $i) => $this->tokens->exchangeCode($code, $record, $this->forExchange("access-$i")) instanceof Udibo\OAuth2\Store\Exchanged);
    }

    public function testRepeatedPendingCode(): void
    {
        $this->codes()->save($this->makeCode());
        $this->expectException(RuntimeException::class);
        $this->codes()->save($this->makeCode());
    }

    private Udibo\OAuth2\Store\MemoryTokenStore $tokens;
    private Udibo\OAuth2\Testing\ManualClock $clock;

    protected function tokens(): Udibo\OAuth2\Store\MemoryTokenStore
    {
        return $this->tokens;
    }

    protected function raceRevocations(#[SensitiveParameter] string $value, int $workers): array
    {
        return $this->runFibers($workers, fn() => $this->tokens->revoke($value, Udibo\OAuth2\TokenTypeHint::RefreshToken));
    }

    protected function raceRotations(#[SensitiveParameter] string $value, int $workers): array
    {
        $current = $this->tokens->getRefreshToken($value);
        return $this->runFibers($workers, fn(int $i) => $this->tokens->rotate($current, $this->pairFixture("next-$i")) !== null);
    }

    protected function raceRevocationWithRotation(string $operation): void
    {
        $parent = $this->tokens->getRefreshToken('r-a');
        $successor = $this->pairFixture('successor');
        $this->runFibers(2, function (int $i) use ($parent, $successor, $operation) {
            if ($i === 0) {
                return $this->tokens->rotate($parent, $successor);
            }
            return match ($operation) {
                'family' => $this->tokens->revokeFamily('family'),
                'user' => $this->tokens->revokeByUser('ut-1'),
                'code' => $this->tokens->revokeCode('code'),
                'revoke' => $this->tokens->revoke('r-a', Udibo\OAuth2\TokenTypeHint::RefreshToken)
                    || ($this->tokens->getRevokedRefreshToken('r-a')?->rotatedAt !== null && $this->tokens->revokeFamily('family')),
            };
        });
    }

    private function runFibers(int $count, Closure $work): array
    {
        $tasks = [];
        for ($i = 0; $i < $count; ++$i) {
            $task = new Fiber(static function () use ($work, $i) {
                Fiber::suspend();
                return $work($i);
            });
            $task->start();
            $tasks[] = $task;
        }
        return array_map(static function (Fiber $task) {
            $task->resume();
            return $task->getReturn();
        }, $tasks);
    }

    private MemoryUserService $users;
    private MemoryClientService $clients;

    protected function setUp(): void
    {
        $this->users = new MemoryUserService();
        $this->clients = new MemoryClientService($this->users);
        $this->clock = new Udibo\OAuth2\Testing\ManualClock(new DateTimeImmutable('@123'));
        $this->tokens = new Udibo\OAuth2\Store\MemoryTokenStore($this->clients, $this->users, $this->clock);
    }

    protected function users(): MemoryUserService
    {
        return $this->users;
    }

    protected function clients(): MemoryClientService
    {
        return $this->clients;
    }

    public function testSharedSubjectNamespace(): void
    {
        $this->registerClient();
        try {
            $this->users->add(new User('client-1', 'one'), new Secret('test'));
            self::fail('User and client shared a subject');
        } catch (InvalidArgumentException $e) {
            self::assertNull($this->users->get('client-1'));
        }
        $other = new MemoryClientService($this->users);
        $this->expectException(InvalidArgumentException::class);
        $other->add(new ClientRegistration('client-1'));
    }

    public function testRefusedRegistrations(): void
    {
        $owner = $this->registerOwner();
        foreach ([
            fn() => $this->clients()->add(new ClientRegistration($owner->id())),
            fn() => $this->users()->add($owner, new Secret('duplicate')),
            fn() => $this->clients()->add(new ClientRegistration('other'), new Secret('')),
            static fn() => new User('', 'name'),
        ] as $invalid) {
            try {
                $invalid();
                self::fail('Invalid registration accepted');
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
        $this->users->add(new User('other', 'other'), new Secret('test'));
        self::assertNotNull($this->users->get('other'));
    }

    protected function requestNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }
    private Udibo\OAuth2\Store\MemoryAuthRequestStorage $requests;

    protected function requests(): Udibo\OAuth2\Store\AuthRequestStorageInterface
    {
        return $this->requests ??= new Udibo\OAuth2\Store\MemoryAuthRequestStorage($this->clock);
    }

    protected function raceRequests(#[SensitiveParameter] array $states): array
    {
        return $this->runFibers(count($states), fn(int $i) => $this->requests()->take($states[$i]));
    }

    public function testRefusalKeepsOuterException(): void
    {
        $inner = new Udibo\OAuth2\OAuth2Error(Udibo\OAuth2\ErrorCode::InvalidGrant, 'private-cause');
        $error = new Udibo\OAuth2\OAuth2Error(Udibo\OAuth2\ErrorCode::ServerError, previous: $inner);
        $refusal = new Udibo\OAuth2\Store\Refused($error);
        self::assertSame($error, $refusal->error);
        self::assertSame($inner, $refusal->error->getPrevious());
        self::assertStringNotContainsString('private-cause', json_encode($refusal, JSON_THROW_ON_ERROR));
    }

    private Udibo\OAuth2\Store\MemoryLockoutStore $lockoutStore;

    protected function lockouts(): Udibo\OAuth2\Store\LockoutStoreInterface
    {
        return $this->lockoutStore ??= new Udibo\OAuth2\Store\MemoryLockoutStore(new Udibo\OAuth2\Testing\ManualClock($this->attemptTime()));
    }

    protected function raceLockouts(string $action, DateTimeImmutable $now): array
    {
        return $this->runFibers(8, fn(int $index) => lockoutWorker($this->lockouts(), $action, $index, $now));
    }

    private Udibo\OAuth2\Store\MemoryOtpStore $otpStore;

    protected function otps(): Udibo\OAuth2\Store\OtpStoreInterface
    {
        return $this->otpStore ??= new Udibo\OAuth2\Store\MemoryOtpStore();
    }

    protected function raceOtps(string $id, string $operation): array
    {
        return $this->runFibers(8, fn() => $operation === 'consume' ? $this->otps()->consume($id) : $this->otps()->recordAttempt($id));
    }

    public function testOtpDigestRedaction(): void
    {
        $record = $this->delivery('private');
        foreach ([json_encode($record), print_r($record, true), serialize($record)] as $output) {
            self::assertStringNotContainsString('digest-private', $output);
        }
        $this->expectException(RuntimeException::class);
        $this->delivery('private');
    }

    public function testInvalidOtpRecord(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->delivery('');
    }

    private Udibo\OAuth2\Store\MemoryMfaStore $mfa;

    protected function mfaStore(): Udibo\OAuth2\Store\MfaStoreInterface
    {
        return $this->mfa ??= new Udibo\OAuth2\Store\MemoryMfaStore();
    }

    protected function raceMfa(string $action, array $arguments): array
    {
        require_once __DIR__ . '/mfa-worker.php';
        return $this->runFibers(count($arguments), fn(int $index) => mfaWorker($this->mfaStore(), $action, $arguments[$index]));
    }

    private Udibo\OAuth2\Store\MemoryPasskeyStore $passkeyStore;

    protected function passkeys(): Udibo\OAuth2\Store\PasskeyStoreInterface
    {
        return $this->passkeyStore ??= new Udibo\OAuth2\Store\MemoryPasskeyStore();
    }

    protected function racePasskeys(string $action): array
    {
        require_once __DIR__ . '/passkey-worker.php';
        return $this->runFibers(8, fn(int $index) => passkeyWorker($this->passkeys(), $action, $index));
    }

    public function testInvalidPasskeyTransport(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Udibo\OAuth2\Store\Passkey('id', 'owner', 'rp', 'bytes', 0, [123], 'hint', false, false, 'name', new DateTimeImmutable());
    }

    public function testInvalidPasskeyBinding(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->credentialFixture('');
    }

    public function testInvalidPasskeyCounter(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Udibo\OAuth2\Store\PasskeyUse(0, 1 << 32, false, new DateTimeImmutable());
    }

    protected function addIdentitySession(string $userId, Udibo\OAuth2\Identity\SessionSummary $session, DateTimeImmutable $expires, ?DateTimeImmutable $idle = null): void
    {
        $this->identitySessions()->add($userId, $session, $expires, $idle);
    }

    protected function liveIdentitySession(string $userId, string $id): bool
    {
        return $this->identitySessions()->isLive($userId, $id);
    }

    private Udibo\OAuth2\Store\MemoryIdentitySessionService $sessions;

    protected function identitySessions(): Udibo\OAuth2\Store\MemoryIdentitySessionService
    {
        return $this->sessions ??= new Udibo\OAuth2\Store\MemoryIdentitySessionService($this->clock);
    }

    protected function raceSessionRevocation(): array
    {
        return $this->runFibers(8, fn() => $this->identitySessions()->revokeAllByUser('alice'));
    }

    public function testIdentitySessionDuplicateId(): void
    {
        $this->seedIdentitySessions();
        $this->expectException(LogicException::class);
        $this->seedIdentitySessions();
    }

    public function testIdentitySessionInvalidId(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Udibo\OAuth2\Identity\SessionSummary('', $this->clock->now(), $this->clock->now());
    }

    public function testIdentitySessionInvalidHeaderEncoding(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Udibo\OAuth2\Identity\SessionSummary('id', $this->clock->now(), $this->clock->now(), "\xff");
    }

    private FailingIdentityStore $identityStore;

    protected function identityUsers(): FailingIdentityStore
    {
        if (!isset($this->identityStore)) {
            $fault = new IdentityFault();
            $clock = new class ($fault, $this->clock) implements Psr\Clock\ClockInterface {
                public function __construct(private IdentityFault $fault, private Psr\Clock\ClockInterface $clock) {}
                public function now(): DateTimeImmutable
                {
                    $this->fault->check('sessions');
                    return $this->clock->now();
                }
            };
            $this->sessions = new Udibo\OAuth2\Store\MemoryIdentitySessionService($clock);
            $this->identityStore = new FailingIdentityStore($this->sessions);
            $this->identityStore->fault = $fault;
        }
        return $this->identityStore;
    }

    protected function failIdentityReset(string $step): void
    {
        $this->identityUsers()->fault->step = $step;
    }

    protected function raceIdentityUpgrade(string $userId, ?Udibo\OAuth2\Identity\PasswordCredential $expected, array $candidates): array
    {
        return $this->runFibers(count($candidates), fn(int $i) => $this->identityUsers()->replaceCredential($userId, $expected, $candidates[$i]));
    }

    private Udibo\OAuth2\Store\MemoryTokenFlowStore $flowStore;

    protected function tokenFlows(): Udibo\OAuth2\Store\MemoryTokenFlowStore
    {
        return $this->flowStore ??= new Udibo\OAuth2\Store\MemoryTokenFlowStore();
    }

    protected function raceTokenFlows(string $operation, array $hashes): array
    {
        require_once __DIR__ . '/flow-worker.php';
        return $this->runFibers(count($hashes), fn(int $index) => flowWorker($this->tokenFlows(), $operation, $hashes[$index], $index));
    }

    public function testTokenFlowBadBinding(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->linkFixture('');
    }
}
